// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Fail-Closed Model-Agnostic Generative Intelligence Client Shim
// Any LLM runtime, agent loop, or MCP tool runner calls gate() before inference or tool execution.
// If the breaker chip is tripped, unreachable, or returns a malformed/mismatched frame, gate() fails CLOSED.

#pragma once

#include "zlb_breaker_abi.h"
#include "zlb_breaker_crypto.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <thread>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace zerolabz::breaker {

struct GateResult {
    bool               allowed{false};
    ZlbBreakerResponse raw{};
};

class ShmBreakerClient {
public:
    ShmBreakerClient() = default;
    ~ShmBreakerClient() { detach(); }

    ShmBreakerClient(const ShmBreakerClient&) = delete;
    ShmBreakerClient& operator=(const ShmBreakerClient&) = delete;

#if !defined(_WIN32)
    bool attach(const char* shm_name) noexcept {
        detach();
        fd_ = ::shm_open(shm_name, O_RDWR, 0);
        if (fd_ < 0) return false;

        void* ptr = ::mmap(nullptr, sizeof(ZlbShmSlot), PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
        if (ptr == MAP_FAILED) {
            ::close(fd_);
            fd_ = -1;
            return false;
        }

        slot_ = static_cast<ZlbShmSlot*>(ptr);
        if (slot_->abi_magic != ZLB_BREAKER_ABI_MAGIC || slot_->abi_version != ZLB_BREAKER_ABI_VERSION) {
            detach();
            return false;
        }
        return true;
    }

    void detach() noexcept {
        if (slot_) {
            ::munmap(slot_, sizeof(ZlbShmSlot));
            slot_ = nullptr;
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }
#else
    bool attach(const char*) noexcept { return false; }
    void detach() noexcept {}
#endif

    /*
     * Fail-closed deterministic gate over lock-free /dev/shm IPC.
     * Returns allowed=false if disconnected, tripped, timed out, or ABI-mismatched.
     */
    GateResult gate(
        uint64_t session_id,
        uint32_t requested_caps,
        uint64_t token_delta,
        uint64_t tool_call_delta,
        int64_t  barrier_margin_fp,
        std::string_view payload_bytes,
        uint64_t timeout_us = 2000) noexcept
    {
        GateResult out{};
        if (!slot_) return out; /* Fail closed when unattached */

        /* Fast-path fail-closed check before even ringing the doorbell */
        if (slot_->published_state.load(std::memory_order_acquire) != ZLB_STATE_CLOSED) {
            out.raw.state = slot_->published_state.load(std::memory_order_acquire);
            out.raw.decision = ZLB_DECISION_DENY_DISCONNECTED;
            return out;
        }

        const uint64_t seq = ++seq_;
        const uint64_t epoch = slot_->published_epoch.load(std::memory_order_acquire);
        const auto digest = crypto::Sha256::hash_str(payload_bytes);

        ZlbBreakerRequest req{};
        req.magic             = ZLB_BREAKER_ABI_MAGIC;
        req.abi_version       = ZLB_BREAKER_ABI_VERSION;
        req.seq               = seq;
        req.expected_epoch    = epoch;
        req.session_id        = session_id;
        req.requested_caps    = requested_caps;
        req.token_delta       = token_delta;
        req.tool_call_delta   = tool_call_delta;
        req.barrier_margin_fp = barrier_margin_fp;
        std::memcpy(req.payload_sha256, digest.data(), 32);

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::microseconds(timeout_us);

        /* Wait for slot IDLE */
        while (slot_->doorbell.load(std::memory_order_acquire) != ZLB_DOORBELL_IDLE) {
            if (std::chrono::steady_clock::now() >= deadline) return out; /* Fail closed on timeout */
            std::this_thread::yield();
        }

        slot_->request = req;
        slot_->doorbell.store(ZLB_DOORBELL_REQ_READY, std::memory_order_release);

        /* Wait for chip response */
        while (slot_->doorbell.load(std::memory_order_acquire) != ZLB_DOORBELL_RESP_READY) {
            if (std::chrono::steady_clock::now() >= deadline) return out; /* Fail closed on chip hang/crash */
            std::this_thread::yield();
        }

        out.raw = slot_->response;
        slot_->doorbell.store(ZLB_DOORBELL_IDLE, std::memory_order_release);

        /* Strict fail-closed validation of returned ABI frame */
        if (out.raw.magic == ZLB_BREAKER_ABI_MAGIC &&
            out.raw.abi_version == ZLB_BREAKER_ABI_VERSION &&
            out.raw.seq == seq &&
            out.raw.state == ZLB_STATE_CLOSED &&
            out.raw.decision == ZLB_DECISION_ALLOW_WITH_PERMIT)
        {
            out.allowed = true;
        }
        return out;
    }

private:
    ZlbShmSlot* slot_{nullptr};
    int         fd_{-1};
    uint64_t    seq_{0};
};

} // namespace zerolabz::breaker
