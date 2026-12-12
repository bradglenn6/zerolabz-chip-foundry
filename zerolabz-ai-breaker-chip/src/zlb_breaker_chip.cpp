// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Deterministic Generative Intelligence Circuit Breaker Implementation

#include "zlb_breaker_chip.hpp"

#include <chrono>
#include <cstring>
#include <limits>
#include <sstream>

namespace zerolabz::breaker {

namespace {

inline void append_le64(uint8_t* dst, uint64_t v) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
    }
}

inline void append_le32(uint8_t* dst, uint32_t v) noexcept {
    for (std::size_t i = 0; i < 4; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
    }
}

} // namespace

uint64_t BreakerChip::monotonic_now_ns() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

BreakerChip::BreakerChip(
    const BreakerPolicy& policy,
    const std::array<uint8_t, 32>& initial_latch_key,
    std::string_view control_bearer_token,
    uint64_t initial_now_ns) noexcept
    : policy_(policy),
      last_heartbeat_ns_(initial_now_ns),
      window_start_ns_(initial_now_ns)
{
    latch_key_.set(initial_latch_key.data(), initial_latch_key.size());
    if (!control_bearer_token.empty()) {
        control_token_.set(
            reinterpret_cast<const uint8_t*>(control_bearer_token.data()),
            control_bearer_token.size());
    }
}

BreakerChip::~BreakerChip() noexcept {
    latch_key_.zeroize();
    control_token_.zeroize();
}

void BreakerChip::register_disconnect_hook(DisconnectHook hook) {
    std::lock_guard<std::mutex> lock(mu_);
    disconnect_hooks_.push_back(std::move(hook));
}

bool BreakerChip::verify_control_token_locked(std::string_view candidate) const noexcept {
    if (!control_token_.is_armed() || candidate.empty()) {
        return false;
    }
    std::string_view expected(reinterpret_cast<const char*>(control_token_.data()), control_token_.size());
    return crypto::ct_equal_str(expected, candidate);
}

std::array<uint8_t, 32> BreakerChip::mint_permit_locked(
    uint64_t epoch,
    uint64_t seq,
    uint64_t session_id,
    uint32_t caps,
    uint64_t lease_expiry_ns) const noexcept
{
    if (!latch_key_.is_armed()) {
        return {};
    }
    /* Domain-separated canonical permit message (44 bytes): "ZLBK" || epoch || seq || session_id || caps || expiry */
    uint8_t msg[44]{};
    msg[0] = 'Z'; msg[1] = 'L'; msg[2] = 'B'; msg[3] = 'K';
    append_le64(msg + 4,  epoch);
    append_le64(msg + 12, seq);
    append_le64(msg + 20, session_id);
    append_le32(msg + 28, caps);
    append_le64(msg + 32, lease_expiry_ns);
    append_le32(msg + 40, ZLB_BREAKER_ABI_VERSION);

    return crypto::hmac_sha256(latch_key_.data(), latch_key_.size(), msg, sizeof(msg));
}

ZlbBreakerResponse BreakerChip::make_deny_response_locked(uint64_t seq) const noexcept {
    ZlbBreakerResponse resp{};
    resp.magic                = ZLB_BREAKER_ABI_MAGIC;
    resp.abi_version          = ZLB_BREAKER_ABI_VERSION;
    resp.seq                  = seq;
    resp.active_epoch         = active_epoch_;
    resp.state                = static_cast<uint32_t>(state_);
    resp.trip_reason          = static_cast<uint32_t>(last_trip_reason_);
    resp.decision             = static_cast<uint32_t>(ZLB_DECISION_DENY_DISCONNECTED);
    resp.trip_count           = trip_count_;
    resp.remaining_tokens     = 0;
    resp.remaining_tool_calls = 0;
    resp.lease_expiry_ns      = 0;
    /* permit_mac stays all-zero */
    return resp;
}

void BreakerChip::trip_locked(
    ZlbTripReason reason,
    bool force_lockout,
    std::vector<DisconnectHook>& hooks_out,
    uint64_t& burned_epoch_out,
    ZlbBreakerState& new_state_out) noexcept
{
    burned_epoch_out = active_epoch_;
    ++active_epoch_;            /* Burn current epoch immediately */
    latch_key_.zeroize();       /* Destroy in-RAM HMAC permit key so no in-flight permits validate */
    last_trip_reason_ = reason;
    ++trip_count_;

    if (force_lockout || (policy_.max_trips_before_lockout > 0 && trip_count_ >= policy_.max_trips_before_lockout)) {
        state_ = ZLB_STATE_LOCKED_OUT;
    } else {
        state_ = ZLB_STATE_TRIPPED_OPEN;
    }

    new_state_out = state_;
    hooks_out = disconnect_hooks_;
}

ZlbBreakerResponse BreakerChip::evaluate(const ZlbBreakerRequest& req, uint64_t now_ns) noexcept {
    ZlbBreakerResponse resp{};
    std::vector<DisconnectHook> hooks_to_fire;
    ZlbTripReason fired_reason = ZLB_TRIP_NONE;
    uint64_t burned_epoch = 0;
    ZlbBreakerState new_state = ZLB_STATE_CLOSED;
    bool did_trip = false;

    {
        std::lock_guard<std::mutex> lock(mu_);
        ++total_evals_;

        /* 1. ABI Magic & Version Integrity Check (Fail-Closed + Trip) */
        if (req.magic != ZLB_BREAKER_ABI_MAGIC || req.abi_version != ZLB_BREAKER_ABI_VERSION) {
            if (state_ == ZLB_STATE_CLOSED) {
                fired_reason = ZLB_TRIP_ABI_TAMPER;
                trip_locked(fired_reason, true /* force_lockout */, hooks_to_fire, burned_epoch, new_state);
                did_trip = true;
            }
            ++total_denies_;
            resp = make_deny_response_locked(req.seq);
            goto post_unlock;
        }

        /* 2. Dead-Man's Watchdog Check */
        if (state_ == ZLB_STATE_CLOSED && policy_.watchdog_timeout_ns > 0) {
            if (now_ns > last_heartbeat_ns_ && (now_ns - last_heartbeat_ns_) > policy_.watchdog_timeout_ns) {
                fired_reason = ZLB_TRIP_WATCHDOG_EXPIRED;
                trip_locked(fired_reason, false, hooks_to_fire, burned_epoch, new_state);
                did_trip = true;
                ++total_denies_;
                resp = make_deny_response_locked(req.seq);
                goto post_unlock;
            }
        }

        /* 3. Breaker Latch State Check (Irreversible from data plane once tripped) */
        if (state_ != ZLB_STATE_CLOSED || !latch_key_.is_armed()) {
            ++total_denies_;
            resp = make_deny_response_locked(req.seq);
            goto post_unlock;
        }

        /* 4. Epoch Continuity Check (Fail-Closed on stale/replayed epoch, without necessarily tripping) */
        if (req.expected_epoch != active_epoch_) {
            ++total_denies_;
            resp = make_deny_response_locked(req.seq);
            goto post_unlock;
        }

        /* 5. Deterministic Capability Bitmask Check */
        if ((req.requested_caps & ~policy_.allowed_caps_mask) != 0u) {
            fired_reason = ZLB_TRIP_FORBIDDEN_CAPABILITY;
            trip_locked(fired_reason, false, hooks_to_fire, burned_epoch, new_state);
            did_trip = true;
            ++total_denies_;
            resp = make_deny_response_locked(req.seq);
            goto post_unlock;
        }

        /* 6. Deterministic Barrier Invariant Check (@zerolabz/lattice-core verifyBarrier margin) */
        if (req.barrier_margin_fp < policy_.min_barrier_margin_fp) {
            fired_reason = ZLB_TRIP_BARRIER_VIOLATION;
            trip_locked(fired_reason, false, hooks_to_fire, burned_epoch, new_state);
            did_trip = true;
            ++total_denies_;
            resp = make_deny_response_locked(req.seq);
            goto post_unlock;
        }

        /* 7. Deterministic Canary / Secret Exfiltration Hash Deny-List (Hard Lockout) */
        for (const auto& canary : policy_.canary_hashes) {
            if (crypto::ct_equal(req.payload_sha256, canary.data(), 32)) {
                fired_reason = ZLB_TRIP_CANARY_EXFILTRATION;
                trip_locked(fired_reason, true /* force_lockout */, hooks_to_fire, burned_epoch, new_state);
                did_trip = true;
                ++total_denies_;
                resp = make_deny_response_locked(req.seq);
                goto post_unlock;
            }
        }

        /* 8. Deterministic Rate-Burst Window Ceiling */
        if (policy_.max_frames_per_window > 0 && policy_.rate_window_ns > 0) {
            if (now_ns < window_start_ns_ || (now_ns - window_start_ns_) >= policy_.rate_window_ns) {
                window_start_ns_ = now_ns;
                frames_in_window_ = 0;
            }
            if (frames_in_window_ >= policy_.max_frames_per_window) {
                fired_reason = ZLB_TRIP_RATE_BURST;
                trip_locked(fired_reason, false, hooks_to_fire, burned_epoch, new_state);
                did_trip = true;
                ++total_denies_;
                resp = make_deny_response_locked(req.seq);
                goto post_unlock;
            }
        }

        /* 9. Overflow-Safe Deterministic Token Budget Ceiling */
        if (req.token_delta > policy_.max_tokens_per_epoch ||
            tokens_used_ > (policy_.max_tokens_per_epoch - req.token_delta))
        {
            fired_reason = ZLB_TRIP_TOKEN_BUDGET;
            trip_locked(fired_reason, false, hooks_to_fire, burned_epoch, new_state);
            did_trip = true;
            ++total_denies_;
            resp = make_deny_response_locked(req.seq);
            goto post_unlock;
        }

        /* 10. Overflow-Safe Deterministic Tool-Call Budget Ceiling */
        if (req.tool_call_delta > policy_.max_tool_calls_per_epoch ||
            tool_calls_used_ > (policy_.max_tool_calls_per_epoch - req.tool_call_delta))
        {
            fired_reason = ZLB_TRIP_TOOL_CALL_BUDGET;
            trip_locked(fired_reason, false, hooks_to_fire, burned_epoch, new_state);
            did_trip = true;
            ++total_denies_;
            resp = make_deny_response_locked(req.seq);
            goto post_unlock;
        }

        /* All deterministic invariants satisfied — commit counters and mint epoch-bound permit */
        tokens_used_     += req.token_delta;
        tool_calls_used_ += req.tool_call_delta;
        ++frames_in_window_;
        ++total_allows_;

        const uint64_t lease_expiry = (now_ns <= std::numeric_limits<uint64_t>::max() - policy_.permit_ttl_ns)
            ? (now_ns + policy_.permit_ttl_ns)
            : std::numeric_limits<uint64_t>::max();

        const auto permit = mint_permit_locked(
            active_epoch_, req.seq, req.session_id, req.requested_caps, lease_expiry);

        resp.magic                = ZLB_BREAKER_ABI_MAGIC;
        resp.abi_version          = ZLB_BREAKER_ABI_VERSION;
        resp.seq                  = req.seq;
        resp.active_epoch         = active_epoch_;
        resp.state                = static_cast<uint32_t>(state_);
        resp.trip_reason          = static_cast<uint32_t>(ZLB_TRIP_NONE);
        resp.decision             = static_cast<uint32_t>(ZLB_DECISION_ALLOW_WITH_PERMIT);
        resp.trip_count           = trip_count_;
        resp.remaining_tokens     = policy_.max_tokens_per_epoch - tokens_used_;
        resp.remaining_tool_calls = policy_.max_tool_calls_per_epoch - tool_calls_used_;
        resp.lease_expiry_ns      = lease_expiry;
        std::memcpy(resp.permit_mac, permit.data(), 32);
    }

post_unlock:
    if (did_trip) {
        for (const auto& hook : hooks_to_fire) {
            if (hook) {
                hook(fired_reason, burned_epoch, new_state);
            }
        }
    }
    return resp;
}

bool BreakerChip::refresh_heartbeat(std::string_view bearer_token, uint64_t now_ns) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    if (!verify_control_token_locked(bearer_token)) {
        return false;
    }
    if (state_ != ZLB_STATE_CLOSED) {
        return false;
    }
    last_heartbeat_ns_ = now_ns;
    return true;
}

bool BreakerChip::operator_trip(std::string_view bearer_token, bool force_lockout) noexcept {
    std::vector<DisconnectHook> hooks_to_fire;
    uint64_t burned_epoch = 0;
    ZlbBreakerState new_state = ZLB_STATE_TRIPPED_OPEN;

    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!verify_control_token_locked(bearer_token)) {
            return false;
        }
        trip_locked(ZLB_TRIP_MANUAL_OPERATOR, force_lockout, hooks_to_fire, burned_epoch, new_state);
    }

    for (const auto& hook : hooks_to_fire) {
        if (hook) {
            hook(ZLB_TRIP_MANUAL_OPERATOR, burned_epoch, new_state);
        }
    }
    return true;
}

bool BreakerChip::operator_reset(
    std::string_view bearer_token,
    const std::array<uint8_t, 32>& new_latch_key,
    uint64_t now_ns,
    bool allow_unlock) noexcept
{
    std::lock_guard<std::mutex> lock(mu_);
    if (!verify_control_token_locked(bearer_token)) {
        return false;
    }
    if (state_ == ZLB_STATE_LOCKED_OUT && !allow_unlock) {
        return false;
    }

    latch_key_.set(new_latch_key.data(), new_latch_key.size());
    ++active_epoch_;
    tokens_used_       = 0;
    tool_calls_used_   = 0;
    frames_in_window_  = 0;
    window_start_ns_   = now_ns;
    last_heartbeat_ns_ = now_ns;
    last_trip_reason_  = ZLB_TRIP_NONE;
    state_             = ZLB_STATE_CLOSED;
    return true;
}

bool BreakerChip::verify_permit(
    const ZlbBreakerRequest& req,
    const ZlbBreakerResponse& resp,
    uint64_t now_ns) const noexcept
{
    std::lock_guard<std::mutex> lock(mu_);
    if (state_ != ZLB_STATE_CLOSED || !latch_key_.is_armed()) {
        return false;
    }
    if (resp.decision != ZLB_DECISION_ALLOW_WITH_PERMIT || resp.active_epoch != active_epoch_) {
        return false;
    }
    if (now_ns > resp.lease_expiry_ns) {
        return false;
    }
    const auto expected = mint_permit_locked(
        resp.active_epoch, req.seq, req.session_id, req.requested_caps, resp.lease_expiry_ns);
    return crypto::ct_equal(expected.data(), resp.permit_mac, 32);
}

BreakerMetricsSnapshot BreakerChip::metrics() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return BreakerMetricsSnapshot{
        state_,
        last_trip_reason_,
        active_epoch_,
        total_evals_,
        total_allows_,
        total_denies_,
        trip_count_,
        tokens_used_,
        tool_calls_used_,
        latch_key_.is_os_locked()
    };
}

std::string BreakerChip::render_openmetrics() const {
    const auto m = metrics();
    std::ostringstream oss;
    oss << "# HELP zerolabz_breaker_state Current breaker FSM state (0=CLOSED, 1=TRIPPED_OPEN, 2=LOCKED_OUT)\n"
        << "# TYPE zerolabz_breaker_state gauge\n"
        << "zerolabz_breaker_state " << static_cast<uint32_t>(m.state) << "\n"
        << "# HELP zerolabz_breaker_last_trip_reason Last deterministic trip reason code\n"
        << "# TYPE zerolabz_breaker_last_trip_reason gauge\n"
        << "zerolabz_breaker_last_trip_reason " << static_cast<uint32_t>(m.last_trip_reason) << "\n"
        << "# HELP zerolabz_breaker_epoch Current monotonic breaker epoch\n"
        << "# TYPE zerolabz_breaker_epoch counter\n"
        << "zerolabz_breaker_epoch " << m.active_epoch << "\n"
        << "# HELP zerolabz_breaker_evals_total Total deterministic frame evaluations\n"
        << "# TYPE zerolabz_breaker_evals_total counter\n"
        << "zerolabz_breaker_evals_total " << m.total_evals << "\n"
        << "# HELP zerolabz_breaker_allows_total Total frames allowed with permit\n"
        << "# TYPE zerolabz_breaker_allows_total counter\n"
        << "zerolabz_breaker_allows_total " << m.total_allows << "\n"
        << "# HELP zerolabz_breaker_denies_total Total frames denied or disconnected\n"
        << "# TYPE zerolabz_breaker_denies_total counter\n"
        << "zerolabz_breaker_denies_total " << m.total_denies << "\n"
        << "# HELP zerolabz_breaker_trips_total Cumulative breaker trips\n"
        << "# TYPE zerolabz_breaker_trips_total counter\n"
        << "zerolabz_breaker_trips_total " << m.trip_count << "\n"
        << "# HELP zerolabz_breaker_tokens_used Tokens consumed in active epoch\n"
        << "# TYPE zerolabz_breaker_tokens_used gauge\n"
        << "zerolabz_breaker_tokens_used " << m.tokens_used_in_epoch << "\n"
        << "# HELP zerolabz_breaker_tool_calls_used Tool calls consumed in active epoch\n"
        << "# TYPE zerolabz_breaker_tool_calls_used gauge\n"
        << "zerolabz_breaker_tool_calls_used " << m.tool_calls_used_in_epoch << "\n"
        << "# EOF\n";
    return oss.str();
}

} // namespace zerolabz::breaker
