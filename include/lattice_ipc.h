#ifndef ZEROLABZ_LATTICE_IPC_H
#define ZEROLABZ_LATTICE_IPC_H

/* ============================================================================
 * liblattice-ipc — Zero-Copy Shared-Memory Producer Client (Header-Only C++20)
 *
 * Connects an application process to a co-located lattice-chip-shell over
 * POSIX /dev/shm without copying payloads or crossing HTTP/TCP stacks.
 * ============================================================================ */

#include "chip_abi.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#if defined(_MSC_VER)
#include <immintrin.h>
#endif

#if defined(__linux__)
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace zerolabz::ipc {

constexpr uint32_t kShmMagic  = 0x5A4C5231u; /* "ZLR1" */
constexpr uint32_t kRingSlots = 65536u;
constexpr uint32_t kRingMask  = kRingSlots - 1u;

/* Exact mirror of chip_shell.cc ShmRingHeader (192 bytes = 3 cache lines) */
struct alignas(64) ShmRingHeader {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t slot_count;
    uint32_t reserved0;
    uint64_t arena_offset;
    uint64_t arena_size;
    uint8_t  pad0[32];

    alignas(64) std::atomic<uint32_t> producer_tail;
    std::atomic<uint32_t>             doorbell;
    uint8_t                           pad1[56];

    alignas(64) std::atomic<uint32_t> consumer_head;
    uint8_t                           pad2[60];
};

static_assert(sizeof(ShmRingHeader) == 192, "ShmRingHeader mismatch");

class ChipClient {
public:
    ChipClient() = default;
    ~ChipClient() { disconnect(); }

    ChipClient(const ChipClient&)            = delete;
    ChipClient& operator=(const ChipClient&) = delete;

    bool connect(const std::string& shm_name) {
#if defined(__linux__)
        fd_ = shm_open(shm_name.c_str(), O_RDWR, 0600);
        if (fd_ < 0) return false;

        struct stat st {};
        if (fstat(fd_, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(ShmRingHeader))) {
            disconnect();
            return false;
        }
        total_bytes_ = static_cast<size_t>(st.st_size);
        base_ = mmap(nullptr, total_bytes_, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
        if (base_ == MAP_FAILED) {
            base_ = nullptr;
            disconnect();
            return false;
        }

        auto* hdr = header();
        if (hdr->magic != kShmMagic ||
            hdr->abi_version != CHIP_ABI_VERSION ||
            hdr->slot_count != kRingSlots) {
            disconnect();
            return false;
        }
        return true;
#else
        (void)shm_name;
        return false;
#endif
    }

    void disconnect() {
#if defined(__linux__)
        if (base_) {
            munmap(base_, total_bytes_);
            base_ = nullptr;
        }
        if (fd_ >= 0) {
            close(fd_);
            fd_ = -1;
        }
#endif
    }

    uint8_t* arena_base() const noexcept {
        return static_cast<uint8_t*>(base_) + header()->arena_offset;
    }

    size_t arena_size() const noexcept {
        return static_cast<size_t>(header()->arena_size);
    }

    // Submit a single descriptor synchronously and wait for the chip to complete it.
    int32_t submit_sync(chip_frame_desc_t& desc) {
        auto* hdr   = header();
        auto* slots = ring_slots();

        const uint32_t tail = hdr->producer_tail.load(std::memory_order_relaxed);
        while ((tail - hdr->consumer_head.load(std::memory_order_acquire)) >= kRingSlots) {
            cpu_relax();
        }

        const uint32_t idx = tail & kRingMask;
        slots[idx] = desc;

        hdr->producer_tail.store(tail + 1, std::memory_order_release);
        hdr->doorbell.fetch_add(1, std::memory_order_release);
#if defined(__linux__)
        syscall(SYS_futex,
                reinterpret_cast<uint32_t*>(&hdr->doorbell),
                FUTEX_WAKE,
                1,
                nullptr,
                nullptr,
                0);
#endif

        const uint32_t target = tail + 1;
        while (static_cast<int32_t>(hdr->consumer_head.load(std::memory_order_acquire) - target) < 0) {
            cpu_relax();
        }

        desc = slots[idx];
        return desc.status;
    }

private:
    ShmRingHeader* header() const noexcept {
        return static_cast<ShmRingHeader*>(base_);
    }

    chip_frame_desc_t* ring_slots() const noexcept {
        return reinterpret_cast<chip_frame_desc_t*>(
            static_cast<uint8_t*>(base_) + sizeof(ShmRingHeader));
    }

    static inline void cpu_relax() noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
        _mm_pause();
#elif defined(__x86_64__)
        __builtin_ia32_pause();
#elif defined(__aarch64__)
        asm volatile("yield" ::: "memory");
#else
        std::this_thread::yield();
#endif
    }

    int    fd_{-1};
    void*  base_{nullptr};
    size_t total_bytes_{0};
};

} // namespace zerolabz::ipc

#endif /* ZEROLABZ_LATTICE_IPC_H */
