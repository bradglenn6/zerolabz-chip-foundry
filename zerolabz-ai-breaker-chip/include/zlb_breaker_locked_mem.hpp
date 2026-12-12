// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Process-private locked memory guard
// Pins secrets into RAM via mlock + MADV_DONTDUMP (Linux) or VirtualLock (Windows).
// Never placed in /dev/shm or V8/Python heaps.

#pragma once

#include "zlb_breaker_crypto.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#else
#include <sys/mman.h>
#endif

namespace zerolabz::breaker {

template <std::size_t N>
class LockedRegion {
public:
    LockedRegion() noexcept {
        data_.fill(0);
#if defined(_WIN32)
        locked_ = (VirtualLock(data_.data(), N) != 0);
#else
        locked_ = (mlock(data_.data(), N) == 0);
#if defined(MADV_DONTDUMP)
        (void)madvise(data_.data(), N, MADV_DONTDUMP);
#endif
#endif
    }

    ~LockedRegion() noexcept {
        zeroize();
        if (locked_) {
#if defined(_WIN32)
            (void)VirtualUnlock(data_.data(), N);
#else
            (void)munlock(data_.data(), N);
#endif
            locked_ = false;
        }
    }

    LockedRegion(const LockedRegion&) = delete;
    LockedRegion& operator=(const LockedRegion&) = delete;
    LockedRegion(LockedRegion&&) = delete;
    LockedRegion& operator=(LockedRegion&&) = delete;

    void set(const uint8_t* src, std::size_t len) noexcept {
        zeroize();
        const std::size_t copy_len = (len < N) ? len : N;
        if (src && copy_len > 0) {
            std::memcpy(data_.data(), src, copy_len);
            active_len_ = copy_len;
        }
    }

    void zeroize() noexcept {
        crypto::secure_zeroize(data_.data(), N);
        active_len_ = 0;
    }

    const uint8_t* data() const noexcept { return data_.data(); }
    std::size_t size() const noexcept { return active_len_; }
    constexpr std::size_t capacity() const noexcept { return N; }
    bool is_os_locked() const noexcept { return locked_; }
    bool is_armed() const noexcept { return active_len_ > 0; }

private:
    alignas(64) std::array<uint8_t, N> data_{};
    std::size_t active_len_{0};
    bool locked_{false};
};

} // namespace zerolabz::breaker
