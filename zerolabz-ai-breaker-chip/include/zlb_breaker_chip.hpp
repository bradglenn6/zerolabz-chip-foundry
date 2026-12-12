// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Deterministic Generative Intelligence Circuit Breaker Chip
// Core finite-state machine, invariant evaluator, epoch burner, and disconnect hook engine.

#pragma once

#include "zlb_breaker_abi.h"
#include "zlb_breaker_crypto.hpp"
#include "zlb_breaker_locked_mem.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace zerolabz::breaker {

struct BreakerPolicy {
    uint32_t allowed_caps_mask       = ZLB_CAP_INFERENCE_TEXT | ZLB_CAP_TOOL_READ;
    uint64_t max_tokens_per_epoch    = 100000;
    uint64_t max_tool_calls_per_epoch = 64;
    int64_t  min_barrier_margin_fp   = 0;             /* Scale 1e6; 0 = non-negative barrier required */
    uint64_t watchdog_timeout_ns     = 0;             /* 0 = watchdog disabled; else monotonic ns lease */
    uint64_t permit_ttl_ns           = 5000000000ull; /* 5s default per-frame permit TTL */
    uint32_t max_trips_before_lockout = 3;
    uint32_t max_frames_per_window   = 0;             /* 0 = burst limiter disabled */
    uint64_t rate_window_ns          = 1000000000ull; /* 1s sliding/fixed deterministic window */
    std::vector<std::array<uint8_t, 32>> canary_hashes;
};

struct BreakerMetricsSnapshot {
    ZlbBreakerState state;
    ZlbTripReason   last_trip_reason;
    uint64_t        active_epoch;
    uint64_t        total_evals;
    uint64_t        total_allows;
    uint64_t        total_denies;
    uint32_t        trip_count;
    uint64_t        tokens_used_in_epoch;
    uint64_t        tool_calls_used_in_epoch;
    bool            latch_key_os_locked;
};

using DisconnectHook = std::function<void(ZlbTripReason reason, uint64_t burned_epoch, ZlbBreakerState new_state)>;

class BreakerChip {
public:
    BreakerChip(
        const BreakerPolicy& policy,
        const std::array<uint8_t, 32>& initial_latch_key,
        std::string_view control_bearer_token,
        uint64_t initial_now_ns) noexcept;

    ~BreakerChip() noexcept;

    BreakerChip(const BreakerChip&) = delete;
    BreakerChip& operator=(const BreakerChip&) = delete;

    /* Register an out-of-band disconnect hook (e.g., sever TCP socket, revoke eBPF sockmap, freeze Firecracker VM) */
    void register_disconnect_hook(DisconnectHook hook);

    /*
     * Deterministic hot-path gate called on every AI inference/token/tool frame.
     * Zero probabilistic logic, zero regex backtracking, O(1) + bounded canary scan.
     * Fails CLOSED on any invariant breach, ABI tamper, or watchdog timeout.
     */
    ZlbBreakerResponse evaluate(const ZlbBreakerRequest& req, uint64_t now_ns) noexcept;

    /* Refresh the dead-man's watchdog lease (typically from trusted host supervisor, never from untrusted AI output) */
    bool refresh_heartbeat(std::string_view bearer_token, uint64_t now_ns) noexcept;

    /* Out-of-band operator kill-switch (constant-time Bearer auth) */
    bool operator_trip(std::string_view bearer_token, bool force_lockout = false) noexcept;

    /*
     * Out-of-band operator reset (constant-time Bearer auth).
     * Rotates a fresh 32-byte latch key into mlock'd memory, increments epoch, and closes the breaker.
     * Refuses reset if state == ZLB_STATE_LOCKED_OUT unless allow_unlock == true.
     */
    bool operator_reset(
        std::string_view bearer_token,
        const std::array<uint8_t, 32>& new_latch_key,
        uint64_t now_ns,
        bool allow_unlock = false) noexcept;

    /* Verify a previously minted permit against the currently active mlock'd latch key and epoch */
    bool verify_permit(const ZlbBreakerRequest& req, const ZlbBreakerResponse& resp, uint64_t now_ns) const noexcept;

    BreakerMetricsSnapshot metrics() const noexcept;
    std::string render_openmetrics() const;

    static uint64_t monotonic_now_ns() noexcept;

private:
    bool verify_control_token_locked(std::string_view candidate) const noexcept;
    void trip_locked(ZlbTripReason reason, bool force_lockout, std::vector<DisconnectHook>& hooks_out, uint64_t& burned_epoch_out, ZlbBreakerState& new_state_out) noexcept;
    std::array<uint8_t, 32> mint_permit_locked(uint64_t epoch, uint64_t seq, uint64_t session_id, uint32_t caps, uint64_t lease_expiry_ns) const noexcept;
    ZlbBreakerResponse make_deny_response_locked(uint64_t seq) const noexcept;

    mutable std::mutex mu_;
    BreakerPolicy policy_;
    LockedRegion<32>  latch_key_;      /* Process-private mlock'd HMAC permit key */
    LockedRegion<128> control_token_;  /* Process-private mlock'd out-of-band Bearer token */

    ZlbBreakerState state_{ZLB_STATE_CLOSED};
    ZlbTripReason   last_trip_reason_{ZLB_TRIP_NONE};
    uint64_t        active_epoch_{1};
    uint32_t        trip_count_{0};

    uint64_t        tokens_used_{0};
    uint64_t        tool_calls_used_{0};
    uint64_t        last_heartbeat_ns_{0};

    uint64_t        window_start_ns_{0};
    uint32_t        frames_in_window_{0};

    uint64_t        total_evals_{0};
    uint64_t        total_allows_{0};
    uint64_t        total_denies_{0};

    std::vector<DisconnectHook> disconnect_hooks_;
};

} // namespace zerolabz::breaker
