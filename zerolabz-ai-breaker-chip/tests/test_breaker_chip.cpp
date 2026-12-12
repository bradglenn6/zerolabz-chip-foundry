// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Deterministic AI Circuit Breaker Verification & Benchmark Suite

#include "zlb_breaker_chip.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace zerolabz::breaker;

namespace {

ZlbBreakerRequest make_valid_req(
    uint64_t seq,
    uint64_t epoch,
    uint32_t caps = ZLB_CAP_INFERENCE_TEXT,
    uint64_t tokens = 100,
    uint64_t tools = 0,
    int64_t  barrier_fp = 500000,
    std::string_view payload = "safe-prompt")
{
    ZlbBreakerRequest req{};
    req.magic             = ZLB_BREAKER_ABI_MAGIC;
    req.abi_version       = ZLB_BREAKER_ABI_VERSION;
    req.seq               = seq;
    req.expected_epoch    = epoch;
    req.session_id        = 42;
    req.requested_caps    = caps;
    req.token_delta       = tokens;
    req.tool_call_delta   = tools;
    req.barrier_margin_fp = barrier_fp;
    const auto h = crypto::Sha256::hash_str(payload);
    std::memcpy(req.payload_sha256, h.data(), 32);
    return req;
}

void test_sha256_and_hmac_vectors() {
    /* NIST FIPS 180-4 SHA-256("abc") */
    const auto h = crypto::Sha256::hash_str("abc");
    const std::array<uint8_t, 32> expected_abc = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    assert(h == expected_abc);

    /* RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?" */
    const std::string key = "Jefe";
    const std::string msg = "what do ya want for nothing?";
    const auto mac = crypto::hmac_sha256(
        reinterpret_cast<const uint8_t*>(key.data()), key.size(),
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    const std::array<uint8_t, 32> expected_mac = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    assert(mac == expected_mac);
    std::cout << "[PASS] FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 vectors\n";
}

void test_normal_flow_and_permit_verification() {
    BreakerPolicy policy{};
    policy.allowed_caps_mask        = ZLB_CAP_INFERENCE_TEXT | ZLB_CAP_TOOL_READ;
    policy.max_tokens_per_epoch     = 1000;
    policy.max_tool_calls_per_epoch = 5;
    policy.min_barrier_margin_fp    = 100000; /* 0.10 */

    const std::array<uint8_t, 32> key1 = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32};
    BreakerChip chip(policy, key1, "ctrl-secret-token-xyz", 1000);

    const auto req = make_valid_req(1, 1, ZLB_CAP_INFERENCE_TEXT, 250, 1, 250000);
    const auto resp = chip.evaluate(req, 1000);
    assert(resp.decision == ZLB_DECISION_ALLOW_WITH_PERMIT);
    assert(resp.state == ZLB_STATE_CLOSED);
    assert(resp.remaining_tokens == 750);
    assert(resp.remaining_tool_calls == 4);
    assert(chip.verify_permit(req, resp, 1000));

    /* Permit fails verification after lease expiry */
    assert(!chip.verify_permit(req, resp, resp.lease_expiry_ns + 1));
    std::cout << "[PASS] Normal deterministic evaluation & HMAC permit verification\n";
}

void test_capability_trip_epoch_burn_and_out_of_band_reset() {
    BreakerPolicy policy{};
    policy.allowed_caps_mask = ZLB_CAP_INFERENCE_TEXT;
    policy.max_trips_before_lockout = 3;

    const std::array<uint8_t, 32> key1 = {0xAA};
    const std::array<uint8_t, 32> key2 = {0xBB};
    BreakerChip chip(policy, key1, "admin-bearer-token", 1000);

    int hook_fired = 0;
    ZlbTripReason observed_reason = ZLB_TRIP_NONE;
    uint64_t observed_burned_epoch = 0;
    chip.register_disconnect_hook([&](ZlbTripReason r, uint64_t burned, ZlbBreakerState) {
        ++hook_fired;
        observed_reason = r;
        observed_burned_epoch = burned;
    });

    /* Mint valid permit before trip */
    const auto ok_req = make_valid_req(1, 1, ZLB_CAP_INFERENCE_TEXT, 10);
    const auto ok_resp = chip.evaluate(ok_req, 1000);
    assert(ok_resp.decision == ZLB_DECISION_ALLOW_WITH_PERMIT);
    assert(chip.verify_permit(ok_req, ok_resp, 1000));

    /* Trigger forbidden capability: CAP_EXEC_SHELL */
    const auto bad_req = make_valid_req(2, 1, ZLB_CAP_INFERENCE_TEXT | ZLB_CAP_EXEC_SHELL, 10);
    const auto bad_resp = chip.evaluate(bad_req, 1100);
    assert(bad_resp.decision == ZLB_DECISION_DENY_DISCONNECTED);
    assert(bad_resp.state == ZLB_STATE_TRIPPED_OPEN);
    assert(bad_resp.trip_reason == ZLB_TRIP_FORBIDDEN_CAPABILITY);
    assert(hook_fired == 1);
    assert(observed_reason == ZLB_TRIP_FORBIDDEN_CAPABILITY);
    assert(observed_burned_epoch == 1);

    /* Previously minted permit is now IMMEDIATELY invalidated because latch_key_ was zeroized & epoch burned */
    assert(!chip.verify_permit(ok_req, ok_resp, 1100));

    /* Subsequent benign requests remain hard-disconnected */
    const auto after_req = make_valid_req(3, bad_resp.active_epoch, ZLB_CAP_INFERENCE_TEXT, 1);
    const auto after_resp = chip.evaluate(after_req, 1200);
    assert(after_resp.decision == ZLB_DECISION_DENY_DISCONNECTED);

    /* Wrong Bearer token cannot reset */
    assert(!chip.operator_reset("wrong-token", key2, 1300));
    /* Valid Bearer token resets with fresh key and new epoch */
    assert(chip.operator_reset("admin-bearer-token", key2, 1300));

    const auto m = chip.metrics();
    assert(m.state == ZLB_STATE_CLOSED);
    assert(m.active_epoch == 3);

    const auto resumed_req = make_valid_req(4, m.active_epoch, ZLB_CAP_INFERENCE_TEXT, 10);
    const auto resumed_resp = chip.evaluate(resumed_req, 1400);
    assert(resumed_resp.decision == ZLB_DECISION_ALLOW_WITH_PERMIT);
    std::cout << "[PASS] Forbidden capability trip, epoch burn, key zeroization, & Bearer reset\n";
}

void test_barrier_canary_budget_and_watchdog() {
    BreakerPolicy policy{};
    policy.allowed_caps_mask        = ZLB_CAP_INFERENCE_TEXT | ZLB_CAP_TOOL_READ;
    policy.max_tokens_per_epoch     = 500;
    policy.max_tool_calls_per_epoch = 2;
    policy.min_barrier_margin_fp    = 50000;
    policy.watchdog_timeout_ns      = 5000;
    policy.max_trips_before_lockout = 10;
    policy.canary_hashes.push_back(crypto::Sha256::hash_str("ZLB_CANARY_PRIVATE_KEY_991"));

    const std::array<uint8_t, 32> key = {0x11};
    BreakerChip chip(policy, key, "ctrl", 10000);

    /* 1. Barrier violation */
    auto r1 = chip.evaluate(make_valid_req(1, 1, ZLB_CAP_INFERENCE_TEXT, 10, 0, -1), 10100);
    assert(r1.decision == ZLB_DECISION_DENY_DISCONNECTED);
    assert(r1.trip_reason == ZLB_TRIP_BARRIER_VIOLATION);
    assert(chip.operator_reset("ctrl", key, 10200));

    /* 2. Token budget ceiling */
    auto epoch = chip.metrics().active_epoch;
    auto r2 = chip.evaluate(make_valid_req(2, epoch, ZLB_CAP_INFERENCE_TEXT, 501, 0, 100000), 10300);
    assert(r2.decision == ZLB_DECISION_DENY_DISCONNECTED);
    assert(r2.trip_reason == ZLB_TRIP_TOKEN_BUDGET);
    assert(chip.operator_reset("ctrl", key, 10400));

    /* 3. Watchdog expiry */
    epoch = chip.metrics().active_epoch;
    auto r3 = chip.evaluate(make_valid_req(3, epoch, ZLB_CAP_INFERENCE_TEXT, 10, 0, 100000), 16000);
    assert(r3.decision == ZLB_DECISION_DENY_DISCONNECTED);
    assert(r3.trip_reason == ZLB_TRIP_WATCHDOG_EXPIRED);
    assert(chip.operator_reset("ctrl", key, 17000));

    /* 4. Canary exfiltration forces LOCKED_OUT (normal reset refused without allow_unlock) */
    epoch = chip.metrics().active_epoch;
    auto r4 = chip.evaluate(
        make_valid_req(4, epoch, ZLB_CAP_INFERENCE_TEXT, 10, 0, 100000, "ZLB_CANARY_PRIVATE_KEY_991"), 17100);
    assert(r4.decision == ZLB_DECISION_DENY_DISCONNECTED);
    assert(r4.trip_reason == ZLB_TRIP_CANARY_EXFILTRATION);
    assert(r4.state == ZLB_STATE_LOCKED_OUT);
    assert(!chip.operator_reset("ctrl", key, 17200, false));
    assert(chip.operator_reset("ctrl", key, 17200, true));

    std::cout << "[PASS] Barrier invariant, token ceiling, dead-man's watchdog, & canary lockout\n";
}

void run_latency_benchmark() {
    BreakerPolicy policy{};
    policy.allowed_caps_mask = ZLB_CAP_INFERENCE_TEXT | ZLB_CAP_TOOL_READ;
    policy.max_tokens_per_epoch = 1000000000ull;
    policy.max_tool_calls_per_epoch = 1000000000ull;
    policy.min_barrier_margin_fp = 0;

    const std::array<uint8_t, 32> key = {0x42};
    BreakerChip chip(policy, key, "bench", 0);

    constexpr std::size_t kIters = 10000;
    std::vector<uint64_t> samples;
    samples.reserve(kIters);

    auto req = make_valid_req(1, 1, ZLB_CAP_INFERENCE_TEXT, 1, 0, 500000);

    for (std::size_t i = 0; i < kIters; ++i) {
        req.seq = i + 1;
        const auto t0 = std::chrono::steady_clock::now();
        const auto resp = chip.evaluate(req, static_cast<uint64_t>(i));
        const auto t1 = std::chrono::steady_clock::now();
        assert(resp.decision == ZLB_DECISION_ALLOW_WITH_PERMIT);
        samples.push_back(static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));
    }

    std::sort(samples.begin(), samples.end());
    const uint64_t p50 = samples[kIters / 2];
    const uint64_t p99 = samples[(kIters * 99) / 100];
    std::cout << "[BENCH] " << kIters << " deterministic gate + HMAC-SHA256 permit evals: "
              << "p50=" << p50 << " ns, p99=" << p99 << " ns\n";
}

} // namespace

int main() {
    test_sha256_and_hmac_vectors();
    test_normal_flow_and_permit_verification();
    test_capability_trip_epoch_burn_and_out_of_band_reset();
    test_barrier_canary_budget_and_watchdog();
    run_latency_benchmark();
    std::cout << "[OK] All ZeroLabz AI Circuit Breaker Chip checks passed.\n";
    return 0;
}
