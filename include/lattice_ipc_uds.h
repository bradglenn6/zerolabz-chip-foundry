#ifndef ZEROLABZ_LATTICE_IPC_UDS_H
#define ZEROLABZ_LATTICE_IPC_UDS_H

/* ============================================================================
 * liblattice-ipc (Phase 2) — Multi-Tenant UDS + SCM_RIGHTS memfd Client
 *
 * Connects to lattice-daemon-shell over a Unix domain socket, receives an
 * isolated, size-sealed memfd ring exclusively for this pod, and exposes the
 * exact same zero-copy submit_sync() API as lattice_ipc.h.
 * ============================================================================ */

#include "lattice_ipc.h"

#if defined(__linux__)
#include <sys/socket.h>
#include <sys/un.h>
#endif

namespace zerolabz::ipc {

struct DaemonHandshakeReply {
    uint32_t magic;
    uint32_t client_id;
    uint64_t total_bytes;
};

class DaemonChipClient {
public:
    DaemonChipClient() = default;
    ~DaemonChipClient() { disconnect(); }

    DaemonChipClient(const DaemonChipClient&)            = delete;
    DaemonChipClient& operator=(const DaemonChipClient&) = delete;

    bool connect_uds(const std::string& sock_path) {
#if !defined(__linux__)
        (void)sock_path;
        return false;
#else
        sock_fd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sock_fd_ < 0) return false;

        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        if (sock_path.size() >= sizeof(addr.sun_path)) {
            disconnect();
            return false;
        }
        std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);

        if (connect(sock_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
            disconnect();
            return false;
        }

        DaemonHandshakeReply reply{};
        struct iovec iov { &reply, sizeof(reply) };
        alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))]{};
        struct msghdr msg {};
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = cmsg_buf;
        msg.msg_controllen = sizeof(cmsg_buf);

        if (recvmsg(sock_fd_, &msg, 0) != static_cast<ssize_t>(sizeof(reply)) ||
            reply.magic != kShmMagic) {
            disconnect();
            return false;
        }

        int received_fd = -1;
        for (struct cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                std::memcpy(&received_fd, CMSG_DATA(c), sizeof(int));
                break;
            }
        }
        if (received_fd < 0) {
            disconnect();
            return false;
        }

        mem_fd_      = received_fd;
        client_id_   = reply.client_id;
        total_bytes_ = static_cast<size_t>(reply.total_bytes);

        base_ = mmap(nullptr, total_bytes_, PROT_READ | PROT_WRITE, MAP_SHARED, mem_fd_, 0);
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
#endif
    }

    void disconnect() {
#if defined(__linux__)
        if (base_) {
            munmap(base_, total_bytes_);
            base_ = nullptr;
        }
        if (mem_fd_ >= 0) {
            close(mem_fd_);
            mem_fd_ = -1;
        }
        if (sock_fd_ >= 0) {
            close(sock_fd_);
            sock_fd_ = -1;
        }
#endif
    }

    uint32_t client_id() const noexcept { return client_id_; }

    uint8_t* arena_base() const noexcept {
        return static_cast<uint8_t*>(base_) + header()->arena_offset;
    }

    size_t arena_size() const noexcept {
        return static_cast<size_t>(header()->arena_size);
    }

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

        const uint32_t target = tail + 1;
        while (static_cast<int32_t>(hdr->consumer_head.load(std::memory_order_acquire) - target) < 0) {
            cpu_relax();
        }

        desc = slots[idx];
        return desc.status;
    }

    int mem_fd() const noexcept { return mem_fd_; }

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

    int      sock_fd_{-1};
    int      mem_fd_{-1};
    uint32_t client_id_{0};
    void*    base_{nullptr};
    size_t   total_bytes_{0};
};

} // namespace zerolabz::ipc

#endif /* ZEROLABZ_LATTICE_IPC_UDS_H */