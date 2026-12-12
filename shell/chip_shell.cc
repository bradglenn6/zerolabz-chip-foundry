/* ============================================================================
 * ZeroLabz Software Chip Host Shell (Phase 1: /dev/shm SPSC Ring Sidecar)
 *
 * Hosts any out-of-tree engine implementing chip_abi.h (zerolabz_chip_entry).
 * Owns shared-memory lifecycle, adaptive-spin/futex SPSC ring drainage,
 * batched dispatch, and deterministic shutdown with crypto_wipe teardown.
 * ============================================================================ */

#include "chip_abi.h"
#include "chip_metrics_http.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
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

namespace {

constexpr uint32_t kShmMagic     = 0x5A4C5231u; /* "ZLR1" */
constexpr uint32_t kRingSlots    = 65536u;      /* Power-of-two SPSC ring */
constexpr uint32_t kRingMask     = kRingSlots - 1u;
constexpr size_t   kMaxBatch     = 64u;
constexpr uint32_t kSpinIters    = 256u;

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

#if defined(__linux__)
inline void futex_wait_timeout(std::atomic<uint32_t>* addr,
                               uint32_t expected,
                               long timeout_ns) noexcept {
    struct timespec ts {};
    ts.tv_sec  = timeout_ns / 1000000000L;
    ts.tv_nsec = timeout_ns % 1000000000L;
    syscall(SYS_futex,
            reinterpret_cast<uint32_t*>(addr),
            FUTEX_WAIT,
            expected,
            &ts,
            nullptr,
            0);
}
#endif

/* Cache-line isolated SPSC shared-memory header (192 bytes = 3 cache lines) */
struct alignas(64) ShmRingHeader {
    /* Cache line 0: immutable layout metadata */
    uint32_t magic{0};
    uint32_t abi_version{0};
    uint32_t slot_count{0};
    uint32_t reserved0{0};
    uint64_t arena_offset{0};
    uint64_t arena_size{0};
    uint8_t  pad0[32]{};

    /* Cache line 1: producer-owned write index (client writes, shell reads) */
    alignas(64) std::atomic<uint32_t> producer_tail{0};
    std::atomic<uint32_t>             doorbell{0};
    uint8_t                           pad1[56]{};

    /* Cache line 2: consumer-owned read index (shell writes, client reads) */
    alignas(64) std::atomic<uint32_t> consumer_head{0};
    uint8_t                           pad2[60]{};
};

static_assert(sizeof(ShmRingHeader) == 192, "ShmRingHeader must span 3 exact cache lines");

struct ShmRegion {
    std::string name;
    int         fd{-1};
    void*       base{nullptr};
    size_t      total_bytes{0};
    bool        unlink_on_close{false};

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

    ~ShmRegion() {
#if defined(__linux__)
        if (base && base != MAP_FAILED) {
            munmap(base, total_bytes);
        }
        if (fd >= 0) {
            close(fd);
        }
        if (unlink_on_close && !name.empty()) {
            shm_unlink(name.c_str());
        }
#endif
    }
};

#if defined(__linux__)
bool map_shm_region(const std::string& shm_name,
                    size_t arena_bytes,
                    bool create_fresh,
                    ShmRegion& out) {
    const size_t ring_bytes   = static_cast<size_t>(kRingSlots) * sizeof(chip_frame_desc_t);
    const size_t arena_offset = sizeof(ShmRingHeader) + ring_bytes;
    const size_t total_bytes  = arena_offset + arena_bytes;

    int flags = O_RDWR | (create_fresh ? O_CREAT : 0);
    int fd = shm_open(shm_name.c_str(), flags, 0600);
    if (fd < 0) {
        std::perror("shm_open");
        return false;
    }
    if (create_fresh && ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) {
        std::perror("ftruncate");
        close(fd);
        return false;
    }

    void* ptr = mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        std::perror("mmap");
        close(fd);
        return false;
    }

    out.name            = shm_name;
    out.fd              = fd;
    out.base            = ptr;
    out.total_bytes     = total_bytes;
    out.unlink_on_close = create_fresh;

    if (create_fresh) {
        // Placement-new starts std::atomic lifetimes cleanly inside mmap'd memory.
        auto* hdr         = new (out.base) ShmRingHeader{};
        hdr->magic        = kShmMagic;
        hdr->abi_version  = CHIP_ABI_VERSION;
        hdr->slot_count   = kRingSlots;
        hdr->arena_offset = arena_offset;
        hdr->arena_size   = arena_bytes;
        hdr->consumer_head.store(0, std::memory_order_release);
    }
    return true;
}
#endif

size_t drain_ring_once(const chip_vtable_t* vtable,
                       chip_instance_t* inst,
                       ShmRingHeader* hdr,
                       chip_frame_desc_t* slots,
                       const chip_arena_view_t& arena) {
    const uint32_t head  = hdr->consumer_head.load(std::memory_order_relaxed);
    const uint32_t tail  = hdr->producer_tail.load(std::memory_order_acquire);
    const uint32_t avail = tail - head;
    if (avail == 0) return 0;

    const uint32_t batch = avail < kMaxBatch ? avail : static_cast<uint32_t>(kMaxBatch);
    const uint32_t idx   = head & kRingMask;

    // Handle contiguous segment vs. ring wrap-around without copying descriptors.
    const uint32_t first_chunk =
        (idx + batch <= kRingSlots) ? batch : (kRingSlots - idx);
    vtable->process_batch(inst, &arena, &slots[idx], first_chunk);

    if (first_chunk < batch) {
        vtable->process_batch(inst, &arena, &slots[0], batch - first_chunk);
    }

    hdr->consumer_head.store(head + batch, std::memory_order_release);
    return batch;
}

int run_self_test(const chip_vtable_t* vtable, chip_instance_t* inst) {
    // Allocate a local in-process ring + arena to verify batching & bounds checks.
    constexpr size_t kTestArenaBytes = 64 * 1024;
    auto hdr   = std::make_unique<ShmRingHeader>();
    auto slots = std::make_unique<chip_frame_desc_t[]>(kRingSlots);
    auto buf   = std::make_unique<uint8_t[]>(kTestArenaBytes);

    hdr->magic       = kShmMagic;
    hdr->abi_version = CHIP_ABI_VERSION;
    hdr->slot_count  = kRingSlots;

    chip_arena_view_t arena{buf.get(), kTestArenaBytes};

    // Frame 0: valid layout but unknown session (expect CHIP_ERR_SESSION_NOT_FOUND)
    chip_frame_desc_t& f0 = slots[0];
    std::memset(&f0, 0, sizeof(f0));
    f0.magic          = CHIP_FRAME_MAGIC;
    f0.opcode         = CHIP_OP_SEAL_1RTT;
    f0.cipher_suite   = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    f0.session_id     = 42;
    f0.flags          = CHIP_FLAG_STRICT_AAD_812 | CHIP_FLAG_IN_PLACE;
    f0.payload_offset = 1024;
    f0.payload_len    = 128;
    f0.aad_offset     = 0;
    f0.aad_len        = CHIP_SPEC_WIRE02_AAD_LEN;
    f0.out_offset     = 1024;
    f0.out_cap        = 256;

    // Frame 1: malicious out-of-bounds offset (expect CHIP_ERR_OOB_OFFSET)
    chip_frame_desc_t& f1 = slots[1];
    std::memset(&f1, 0, sizeof(f1));
    f1.magic          = CHIP_FRAME_MAGIC;
    f1.opcode         = CHIP_OP_SEAL_1RTT;
    f1.cipher_suite   = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    f1.payload_offset = static_cast<uint32_t>(kTestArenaBytes - 8);
    f1.payload_len    = 64;

    hdr->producer_tail.store(2, std::memory_order_release);

    const size_t drained = drain_ring_once(vtable, inst, hdr.get(), slots.get(), arena);
    uint32_t next_epoch  = 0;
    const int32_t rot_rc = vtable->rotate_epoch(inst, &next_epoch);

    chip_metrics_t m{};
    vtable->metrics(inst, &m);

    const bool ok = (drained == 2) &&
                    (f0.status == CHIP_ERR_SESSION_NOT_FOUND) &&
                    (f1.status == CHIP_ERR_OOB_OFFSET) &&
                    (rot_rc == CHIP_OK && next_epoch == 2) &&
                    (m.frames_oob_rejected == 1) &&
                    (m.epoch_rotations == 1);

    std::printf("[self-test] chip=%s@%s drained=%zu f0=%d f1=%d epoch=%u oob=%llu -> %s\n",
                vtable->name,
                vtable->version,
                drained,
                f0.status,
                f1.status,
                m.active_epoch_id,
                static_cast<unsigned long long>(m.frames_oob_rejected),
                ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    std::string shm_name = "/zerolabz-lattice-chip0";
    size_t arena_mb      = 16;
    size_t mlock_mb      = 64;
    bool     self_test    = false;
    uint16_t metrics_port = 9091;
    bool     metrics_loopback = false;
    bool     metrics_cors = false;
    std::string control_token_file;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (std::strcmp(argv[i], "--shm") == 0 && i + 1 < argc) {
            shm_name = argv[++i];
        } else if (std::strcmp(argv[i], "--arena-mb") == 0 && i + 1 < argc) {
            arena_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--mlock-mb") == 0 && i + 1 < argc) {
            mlock_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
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

    const chip_vtable_t* vtable = zerolabz_chip_entry();
    if (!vtable || vtable->abi_version != CHIP_ABI_VERSION) {
        std::fprintf(stderr, "fatal: incompatible chip ABI\n");
        return 1;
    }

    chip_config_t cfg{};
    cfg.abi_version        = CHIP_ABI_VERSION;
    cfg.default_suite      = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    cfg.mlock_budget_bytes = mlock_mb * 1024u * 1024u;
    cfg.max_sessions       = 4096;
    cfg.enforce_strict_aad = 1;

    chip_instance_t* inst = nullptr;
    if (vtable->init(&cfg, &inst) != CHIP_OK) {
        std::fprintf(stderr, "fatal: chip_init failed\n");
        return 1;
    }

    if (self_test) {
        const int rc = run_self_test(vtable, inst);
        vtable->shutdown(inst);
        return rc;
    }

#if defined(__linux__)
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    ShmRegion region;
    if (!map_shm_region(shm_name, arena_mb * 1024u * 1024u, true, region)) {
        vtable->shutdown(inst);
        return 1;
    }

    std::string control_token;
    if (!control_token_file.empty()) {
        if (!zerolabz::control::load_control_token_file(control_token_file, control_token)) {
            std::fprintf(stderr, "fatal: failed to read non-empty control token from %s\n", control_token_file.c_str());
            vtable->shutdown(inst);
            return 1;
        }
    }

    zerolabz::control::MetricsHttpServer metrics_srv;
    if (metrics_port > 0) {
        metrics_srv.start(metrics_port, vtable, inst, metrics_loopback, metrics_cors, std::move(control_token));
    }
    std::printf("[chip-shell] %s@%s listening on shm=%s (slots=%u, arena=%zu MiB, metrics=:%u)\n",
                vtable->name, vtable->version, shm_name.c_str(), kRingSlots, arena_mb, metrics_srv.bound_port());

    auto* hdr   = region.header();
    auto* slots = region.slots();
    auto  arena = region.arena();

    uint32_t idle_spins = 0;
    while (g_running.load(std::memory_order_acquire)) {
        const size_t n = drain_ring_once(vtable, inst, hdr, slots, arena);
        if (n > 0) {
            idle_spins = 0;
            continue;
        }
        if (++idle_spins < kSpinIters) {
            cpu_relax();
        } else {
            const uint32_t bell = hdr->doorbell.load(std::memory_order_acquire);
            futex_wait_timeout(&hdr->doorbell, bell, 5000000L /* 5 ms poll cap */);
            idle_spins = 0;
        }
    }

    metrics_srv.stop();
    vtable->shutdown(inst);
    std::printf("[chip-shell] clean shutdown complete\n");
    return 0;
#else
    std::fprintf(stderr, "fatal: /dev/shm sidecar loop requires Linux (use --self-test)\n");
    vtable->shutdown(inst);
    return 1;
#endif
}
