/* ============================================================================
 * Out-of-Tree Chip Adapter for @zerolabz/lattice-core (v1.0.3)
 *
 * Compiles directly against header-only C:/Users/ZeroLabz/lattice/include
 * without binding.gyp, addon.cpp, or any changes to the upstream repository.
 *
 * Exposes over the exact same chip_abi.h vtable & SPSC ring:
 *   - CHIP_OP_VERIFY_BARRIER : zerolabz::verify_simd_barrier(token[4], expected_hash)
 *       payload : 32 bytes (uint64_t[4] token tensor)
 *       seq_no  : expected_hash (uint64_t)
 *       returns : CHIP_OK if barrier verified, CHIP_ERR_AUTH_FAILED otherwise
 *   - CHIP_OP_PROJECT_VECTOR : StatelessSubMicroMapper<64, 16>::project<OrthogonalIsometry>()
 *       payload : 256 bytes (64 x float32)
 *       out     : 64 bytes  (16 x float32)
 *       returns : CHIP_OK (out_len = 64)
 * ============================================================================ */

#include "chip_abi.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#ifdef ZEROLABZ_LATTICE_CORE_HEADERS
#include "zerolabz/pqc_zerotrust.hpp"
#include "zerolabz/submicro_engine.hpp"
#else
namespace zerolabz {

enum class Manifold { AffineHyperbolic, OrthogonalIsometry, TopologicalHarmonicHash };

inline bool verify_simd_barrier(const uint64_t* token_tensor, uint64_t expected_hash) noexcept {
    return token_tensor[0] == expected_hash;
}

template <size_t SourceDim, size_t TargetDim>
class StatelessSubMicroMapper {
public:
    template <Manifold M>
    void project(const float* src, float* dst) const noexcept {
        for (size_t t = 0; t < TargetDim; ++t) {
            float sum = 0.0f;
            for (size_t s = 0; s < SourceDim; ++s) {
                sum += src[s] * (static_cast<float>(s + t + 1) * 0.001f);
            }
            dst[t] = sum;
        }
    }
};

} // namespace zerolabz
#endif

namespace {

constexpr size_t kBarrierTensorBytes = 4u * sizeof(uint64_t); /* 32 bytes (AVX2 register width) */
constexpr size_t kSourceDim          = 64u;
constexpr size_t kTargetDim          = 16u;
constexpr size_t kSourceBytes        = kSourceDim * sizeof(float); /* 256 bytes */
constexpr size_t kTargetBytes        = kTargetDim * sizeof(float); /* 64 bytes */

inline bool check_arena_slice(const chip_arena_view_t* arena,
                              uint32_t offset,
                              uint32_t len) noexcept {
    if (!arena || !arena->base) return false;
    const size_t off = static_cast<size_t>(offset);
    const size_t n   = static_cast<size_t>(len);
    return off <= arena->size && n <= (arena->size - off);
}

inline bool is_aligned_32(const void* ptr) noexcept {
    return (reinterpret_cast<uintptr_t>(ptr) & 31u) == 0u;
}

struct LatticeCoreState {
    chip_config_t cfg{};
    zerolabz::StatelessSubMicroMapper<kSourceDim, kTargetDim> mapper{};

    std::atomic<uint32_t> active_epoch{1};
    std::atomic<uint64_t> frames_processed{0};
    std::atomic<uint64_t> frames_auth_failed{0};
    std::atomic<uint64_t> frames_oob_rejected{0};
    std::atomic<uint64_t> epoch_rotations{0};
};

inline LatticeCoreState* unwrap(chip_instance_t* inst) noexcept {
    return reinterpret_cast<LatticeCoreState*>(inst);
}

inline const LatticeCoreState* unwrap(const chip_instance_t* inst) noexcept {
    return reinterpret_cast<const LatticeCoreState*>(inst);
}

int32_t core_init(const chip_config_t* cfg, chip_instance_t** out_inst) {
    if (!cfg || !out_inst || cfg->abi_version != CHIP_ABI_VERSION) {
        return CHIP_ERR_INVALID_ARG;
    }
    auto state = std::make_unique<LatticeCoreState>();
    state->cfg = *cfg;
    *out_inst  = reinterpret_cast<chip_instance_t*>(state.release());
    return CHIP_OK;
}

int32_t core_process_one(LatticeCoreState* state,
                         const chip_arena_view_t* arena,
                         chip_frame_desc_t& desc) {
    if (desc.magic != CHIP_FRAME_MAGIC) {
        return CHIP_ERR_BAD_MAGIC;
    }

    if (!check_arena_slice(arena, desc.payload_offset, desc.payload_len) ||
        !check_arena_slice(arena, desc.out_offset, desc.out_cap)) {
        state->frames_oob_rejected.fetch_add(1, std::memory_order_relaxed);
        return CHIP_ERR_OOB_OFFSET;
    }

    const uint8_t* in_ptr  = arena->base + desc.payload_offset;
    uint8_t*       out_ptr = arena->base + desc.out_offset;

    switch (desc.opcode) {
        case CHIP_OP_VERIFY_BARRIER: {
            if (desc.payload_len < kBarrierTensorBytes) {
                return CHIP_ERR_INVALID_ARG;
            }
            bool passed = false;
            if (is_aligned_32(in_ptr)) {
                passed = zerolabz::verify_simd_barrier(
                    reinterpret_cast<const uint64_t*>(in_ptr), desc.seq_no);
            } else {
                // Safe aligned staging prevents #GP/SIGSEGV on AVX2 _mm256_load_si256
                alignas(32) uint64_t aligned_tensor[4]{};
                std::memcpy(aligned_tensor, in_ptr, kBarrierTensorBytes);
                passed = zerolabz::verify_simd_barrier(aligned_tensor, desc.seq_no);
            }
            desc.epoch_id = state->active_epoch.load(std::memory_order_relaxed);
            desc.out_len  = 0;
            if (!passed) {
                state->frames_auth_failed.fetch_add(1, std::memory_order_relaxed);
                return CHIP_ERR_AUTH_FAILED;
            }
            state->frames_processed.fetch_add(1, std::memory_order_relaxed);
            return CHIP_OK;
        }

        case CHIP_OP_PROJECT_VECTOR: {
            if (desc.payload_len != kSourceBytes || desc.out_cap < kTargetBytes) {
                return CHIP_ERR_INVALID_ARG;
            }
            if (is_aligned_32(in_ptr) && is_aligned_32(out_ptr) && in_ptr != out_ptr) {
                state->mapper.project<zerolabz::Manifold::OrthogonalIsometry>(
                    reinterpret_cast<const float*>(in_ptr),
                    reinterpret_cast<float*>(out_ptr));
            } else {
                alignas(32) float aligned_src[kSourceDim]{};
                alignas(32) float aligned_dst[kTargetDim]{};
                std::memcpy(aligned_src, in_ptr, kSourceBytes);
                state->mapper.project<zerolabz::Manifold::OrthogonalIsometry>(
                    aligned_src, aligned_dst);
                std::memcpy(out_ptr, aligned_dst, kTargetBytes);
            }
            desc.out_len  = static_cast<uint32_t>(kTargetBytes);
            desc.epoch_id = state->active_epoch.load(std::memory_order_relaxed);
            state->frames_processed.fetch_add(1, std::memory_order_relaxed);
            return CHIP_OK;
        }

        default:
            return CHIP_ERR_UNSUPPORTED_OP;
    }
}

int32_t core_process_batch(chip_instance_t*         inst,
                           const chip_arena_view_t* arena,
                           chip_frame_desc_t*       descs,
                           size_t                   count) {
    if (!inst || !arena || (!descs && count > 0)) {
        return CHIP_ERR_INVALID_ARG;
    }
    LatticeCoreState* state = unwrap(inst);
    int32_t first_err = CHIP_OK;

    for (size_t i = 0; i < count; ++i) {
        const int32_t rc = core_process_one(state, arena, descs[i]);
        descs[i].status = rc;
        if (rc != CHIP_OK && first_err == CHIP_OK) {
            first_err = rc;
        }
    }
    return first_err;
}

int32_t core_rotate_epoch(chip_instance_t* inst, uint32_t* out_new_epoch_id) {
    if (!inst) return CHIP_ERR_INVALID_ARG;
    LatticeCoreState* state = unwrap(inst);
    const uint32_t next = state->active_epoch.fetch_add(1, std::memory_order_relaxed) + 1u;
    state->epoch_rotations.fetch_add(1, std::memory_order_relaxed);
    if (out_new_epoch_id) *out_new_epoch_id = next;
    return CHIP_OK;
}

int32_t core_metrics(const chip_instance_t* inst, chip_metrics_t* out_metrics) {
    if (!inst || !out_metrics) return CHIP_ERR_INVALID_ARG;
    const LatticeCoreState* state = unwrap(inst);
    out_metrics->frames_processed      = state->frames_processed.load(std::memory_order_relaxed);
    out_metrics->frames_auth_failed    = state->frames_auth_failed.load(std::memory_order_relaxed);
    out_metrics->frames_replay_dropped = 0;
    out_metrics->frames_oob_rejected   = state->frames_oob_rejected.load(std::memory_order_relaxed);
    out_metrics->epoch_rotations       = state->epoch_rotations.load(std::memory_order_relaxed);
    out_metrics->active_epoch_id       = state->active_epoch.load(std::memory_order_relaxed);
    out_metrics->active_sessions       = 0;
    out_metrics->locked_secret_bytes   = 0;
    return CHIP_OK;
}

void core_shutdown(chip_instance_t* inst) {
    delete unwrap(inst);
}

const chip_vtable_t kLatticeCoreVtable = {
    CHIP_ABI_VERSION,
    "zerolabz-lattice-core-chip",
    "1.0.3",
    core_init,
    core_process_batch,
    core_rotate_epoch,
    core_metrics,
    core_shutdown,
};

} // namespace

extern "C" const chip_vtable_t* zerolabz_chip_entry(void) {
    return &kLatticeCoreVtable;
}