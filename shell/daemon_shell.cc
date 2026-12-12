/* ============================================================================
 * ZeroLabz Software Chip — Phase 2 Node-Level DaemonSet Host Shell
 *
 * Multi-tenant isolation via per-client anonymous memfd_create() + SCM_RIGHTS:
 *   - No shared /dev/shm paths between pods.
 *   - Every connecting pod gets its own private memfd ring + arena.
 *   - Each memfd is sealed with F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL
 *     before handing the FD to the client, preventing malicious ftruncate()
 *     SIGBUS attacks against the host daemon.
 *   - Optional zero-dependency Linux control & OpenMetrics HTTP server
 *     (--metrics-port <port>) exposing /healthz, /readyz, /metrics, and
 *     POST /v1/rotate-epoch.
 *   - Reuses chip_abi.h and wire_v02.cc verbatim with zero upstream changes.
 * ============================================================================ */

#include "chip_abi.h"
#include "chip_metrics_http.h"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#if defined(_MSC_VER)
#include <immintrin.h>
#endif
#include <vector>

#if defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace {

constexpr uint32_t kShmMagic  = 0x5A4C5231u; /* "ZLR1" */
constexpr uint32_t kRingSlots = 65536u;
constexpr uint32_t kRingMask  = kRingSlots - 1u;
constexpr size_t   kMaxBatch  = 64u;

std::atomic<bool> g_running{true};

void handle_signal(int) noexcept {
    g_running.store(false, std::memory_order_release);
}

inline void cpu_relax() noexcept {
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

/* Exact 192-byte / 3-cache-line ring header shared with lattice_ipc.h */
struct alignas(64) ShmRingHeader {
    uint32_t magic{0};
    uint32_t abi_version{0};
    uint32_t slot_count{0};
    uint32_t reserved0{0};
    uint64_t arena_offset{0};
    uint64_t arena_size{0};
    uint8_t  pad0[32]{};

    alignas(64) std::atomic<uint32_t> producer_tail{0};
    std::atomic<uint32_t>             doorbell{0};
    uint8_t                           pad1[56]{};

    alignas(64) std::atomic<uint32_t> consumer_head{0};
    uint8_t                           pad2[60]{};
};

static_assert(sizeof(ShmRingHeader) == 192, "ShmRingHeader must span 3 exact cache lines");

struct HandshakeReply {
    uint32_t magic;
    uint32_t client_id;
    uint64_t total_bytes;
};

#if defined(__linux__)
struct ClientRing {
    uint32_t client_id{0};
    pid_t    peer_pid{0};
    uid_t    peer_uid{0};
    int      sock_fd{-1};
    int      mem_fd{-1};
    void*    base{nullptr};
    size_t   total_bytes{0};

    ClientRing() = default;
    ClientRing(const ClientRing&)            = delete;
    ClientRing& operator=(const ClientRing&) = delete;

    ~ClientRing() {
        if (base && base != MAP_FAILED) munmap(base, total_bytes);
        if (mem_fd >= 0) close(mem_fd);
        if (sock_fd >= 0) close(sock_fd);
    }

    ShmRingHeader* header() const noexcept {
        return static_cast<ShmRingHeader*>(base);
    }
    chip_frame_desc_t* slots() const noexcept {
        return reinterpret_cast<chip_frame_desc_t*>(
            static_cast<uint8_t*>(base) + sizeof(ShmRingHeader));
    }
    chip_arena_view_t arena() const noexcept {
        auto* hdr = header();
        return chip_arena_view_t{
            static_cast<uint8_t*>(base) + hdr->arena_offset,
            static_cast<size_t>(hdr->arena_size),
        };
    }
};

bool send_fd_with_handshake(int sock_fd, int fd_to_send, const HandshakeReply& reply) {
    struct iovec iov {};
    iov.iov_base = const_cast<HandshakeReply*>(&reply);
    iov.iov_len  = sizeof(reply);

    alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))]{};
    struct msghdr msg {};
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);

    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level     = SOL_SOCKET;
    cmsg->cmsg_type      = SCM_RIGHTS;
    cmsg->cmsg_len       = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    return sendmsg(sock_fd, &msg, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof(reply));
}

std::unique_ptr<ClientRing> provision_client_ring(int client_sock,
                                                  uint32_t client_id,
                                                  size_t arena_bytes) {
    struct ucred cred {};
    socklen_t cred_len = sizeof(cred);
    if (getsockopt(client_sock, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
        std::perror("SO_PEERCRED");
        close(client_sock);
        return nullptr;
    }

    const size_t ring_bytes   = static_cast<size_t>(kRingSlots) * sizeof(chip_frame_desc_t);
    const size_t arena_offset = sizeof(ShmRingHeader) + ring_bytes;
    const size_t total_bytes  = arena_offset + arena_bytes;

    // Allocate an anonymous, pod-private memfd with sealing enabled.
    const std::string label = "zerolabz-pod-" + std::to_string(client_id);
    int mfd = memfd_create(label.c_str(), MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0) {
        std::perror("memfd_create");
        close(client_sock);
        return nullptr;
    }
    if (ftruncate(mfd, static_cast<off_t>(total_bytes)) != 0) {
        std::perror("ftruncate(memfd)");
        close(mfd);
        close(client_sock);
        return nullptr;
    }

    // Seal file size permanently so an untrusted pod cannot shrink the memfd
    // and trigger SIGBUS inside the host daemon.
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) != 0) {
        std::perror("fcntl(F_ADD_SEALS)");
        close(mfd);
        close(client_sock);
        return nullptr;
    }

    void* ptr = mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (ptr == MAP_FAILED) {
        std::perror("mmap(memfd)");
        close(mfd);
        close(client_sock);
        return nullptr;
    }

    auto* hdr         = new (ptr) ShmRingHeader{};
    hdr->magic        = kShmMagic;
    hdr->abi_version  = CHIP_ABI_VERSION;
    hdr->slot_count   = kRingSlots;
    hdr->arena_offset = arena_offset;
    hdr->arena_size   = arena_bytes;
    hdr->consumer_head.store(0, std::memory_order_release);

    HandshakeReply reply{kShmMagic, client_id, static_cast<uint64_t>(total_bytes)};
    if (!send_fd_with_handshake(client_sock, mfd, reply)) {
        std::perror("sendmsg(SCM_RIGHTS)");
        munmap(ptr, total_bytes);
        close(mfd);
        close(client_sock);
        return nullptr;
    }

    auto ring         = std::make_unique<ClientRing>();
    ring->client_id   = client_id;
    ring->peer_pid    = cred.pid;
    ring->peer_uid    = cred.uid;
    ring->sock_fd     = client_sock;
    ring->mem_fd      = mfd;
    ring->base        = ptr;
    ring->total_bytes = total_bytes;
    return ring;
}

size_t drain_client_ring(const chip_vtable_t* vtable,
                         chip_instance_t* inst,
                         ClientRing& ring) {
    auto* hdr   = ring.header();
    auto* slots = ring.slots();
    auto  arena = ring.arena();

    const uint32_t head  = hdr->consumer_head.load(std::memory_order_relaxed);
    const uint32_t tail  = hdr->producer_tail.load(std::memory_order_acquire);
    const uint32_t avail = tail - head;
    if (avail == 0) return 0;

    const uint32_t batch       = avail < kMaxBatch ? avail : static_cast<uint32_t>(kMaxBatch);
    const uint32_t idx         = head & kRingMask;
    const uint32_t first_chunk = (idx + batch <= kRingSlots) ? batch : (kRingSlots - idx);

    vtable->process_batch(inst, &arena, &slots[idx], first_chunk);
    if (first_chunk < batch) {
        vtable->process_batch(inst, &arena, &slots[0], batch - first_chunk);
    }

    hdr->consumer_head.store(head + batch, std::memory_order_release);
    return batch;
}

bool peer_disconnected(int sock_fd) noexcept {
    struct pollfd pfd { sock_fd, POLLHUP | POLLERR, 0 };
    if (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) {
        return true;
    }
    return false;
}
#endif

} // namespace

int main(int argc, char** argv) {
    std::string sock_path  = "/run/zerolabz/chip.sock";
    size_t arena_mb        = 4;
    size_t mlock_mb        = 64;
    uint32_t max_clients   = 64;
    uint16_t metrics_port  = 0;
    bool metrics_loopback  = false;
    bool metrics_cors      = false;
    std::string control_token_file;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (std::strcmp(argv[i], "--arena-mb") == 0 && i + 1 < argc) {
            arena_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--mlock-mb") == 0 && i + 1 < argc) {
            mlock_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--max-clients") == 0 && i + 1 < argc) {
            max_clients = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--metrics-port") == 0 && i + 1 < argc) {
            metrics_port = static_cast<uint16_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--metrics-loopback") == 0) {
            metrics_loopback = true;
        } else if (std::strcmp(argv[i], "--metrics-cors") == 0) {
            metrics_cors = true;
        } else if (std::strcmp(argv[i], "--control-token-file") == 0 && i + 1 < argc) {
            control_token_file = argv[++i];
        }
    }

#if !defined(__linux__)
    (void)metrics_port;
    (void)metrics_loopback;
    (void)metrics_cors;
    (void)control_token_file;
    std::fprintf(stderr, "fatal: Phase 2 memfd+SCM_RIGHTS daemon requires Linux\n");
    return 1;
#else
    const chip_vtable_t* vtable = zerolabz_chip_entry();
    if (!vtable || vtable->abi_version != CHIP_ABI_VERSION) {
        std::fprintf(stderr, "fatal: incompatible chip ABI\n");
        return 1;
    }

    chip_config_t cfg{};
    cfg.abi_version        = CHIP_ABI_VERSION;
    cfg.default_suite      = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    cfg.mlock_budget_bytes = mlock_mb * 1024u * 1024u;
    cfg.max_sessions       = 16384;
    cfg.enforce_strict_aad = 1;

    chip_instance_t* inst = nullptr;
    if (vtable->init(&cfg, &inst) != CHIP_OK) {
        std::fprintf(stderr, "fatal: chip_init failed\n");
        return 1;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    unlink(sock_path.c_str());
    int listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        std::perror("socket(AF_UNIX)");
        vtable->shutdown(inst);
        return 1;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        std::fprintf(stderr, "fatal: socket path too long\n");
        close(listen_fd);
        vtable->shutdown(inst);
        return 1;
    }
    std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);

    if (bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::perror("bind(AF_UNIX)");
        close(listen_fd);
        vtable->shutdown(inst);
        return 1;
    }
    chmod(sock_path.c_str(), 0660);

    if (listen(listen_fd, 64) != 0) {
        std::perror("listen");
        close(listen_fd);
        unlink(sock_path.c_str());
        vtable->shutdown(inst);
        return 1;
    }

    std::string control_token;
    if (!control_token_file.empty()) {
        if (!zerolabz::control::load_control_token_file(control_token_file, control_token)) {
            std::fprintf(stderr, "fatal: failed to read non-empty control token from %s\n", control_token_file.c_str());
            close(listen_fd);
            unlink(sock_path.c_str());
            vtable->shutdown(inst);
            return 1;
        }
    }

    zerolabz::control::MetricsHttpServer metrics_http;
    if (metrics_port > 0) {
        if (!metrics_http.start(metrics_port, vtable, inst, metrics_loopback, metrics_cors, std::move(control_token))) {
            std::fprintf(stderr, "fatal: failed to bind metrics HTTP port %u\n", metrics_port);
            close(listen_fd);
            unlink(sock_path.c_str());
            vtable->shutdown(inst);
            return 1;
        }
        std::printf("[daemon-shell] control/metrics HTTP listening on :%u (/healthz /readyz /metrics /v1/rotate-epoch)\n",
                    metrics_http.bound_port());
    }

    std::printf("[daemon-shell] %s@%s listening on %s (per-pod memfd=%zu MiB, max_clients=%u)\n",
                vtable->name, vtable->version, sock_path.c_str(), arena_mb, max_clients);
    std::fflush(stdout);

    std::vector<std::unique_ptr<ClientRing>> clients;
    uint32_t next_client_id = 1;
    uint32_t idle_ticks     = 0;

    while (g_running.load(std::memory_order_acquire)) {
        // 1. Accept any newly connecting pods (non-blocking)
        for (;;) {
            int cfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                break;
            }
            if (clients.size() >= max_clients) {
                close(cfd);
                continue;
            }
            auto ring = provision_client_ring(cfd, next_client_id++, arena_mb * 1024u * 1024u);
            if (ring) {
                std::printf("[daemon-shell] provisioned isolated memfd for client=%u pid=%d uid=%u\n",
                            ring->client_id, static_cast<int>(ring->peer_pid), ring->peer_uid);
                std::fflush(stdout);
                clients.push_back(std::move(ring));
            }
        }

        // 2. Drain all active pod rings round-robin
        size_t total_drained = 0;
        for (size_t i = 0; i < clients.size();) {
            total_drained += drain_client_ring(vtable, inst, *clients[i]);
            if (peer_disconnected(clients[i]->sock_fd)) {
                std::printf("[daemon-shell] reclaimed isolated memfd for client=%u\n",
                            clients[i]->client_id);
                std::fflush(stdout);
                clients.erase(clients.begin() + static_cast<std::ptrdiff_t>(i));
            } else {
                ++i;
            }
        }

        if (total_drained > 0) {
            idle_ticks = 0;
        } else if (++idle_ticks < 256) {
            cpu_relax();
        } else {
            struct pollfd pfd { listen_fd, POLLIN, 0 };
            poll(&pfd, 1, 1); /* 1 ms idle sleep cap */
            idle_ticks = 0;
        }
    }

    metrics_http.stop();
    clients.clear();
    close(listen_fd);
    unlink(sock_path.c_str());
    vtable->shutdown(inst);
    std::printf("[daemon-shell] clean shutdown complete\n");
    return 0;
#endif
}
