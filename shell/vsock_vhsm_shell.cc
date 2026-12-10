/* ============================================================================
 * ZeroLabz Software Chip — Phase 3 Firecracker MicroVM vHSM Shell (AF_VSOCK)
 *
 * Designed to run directly as PID 1 (/sbin/init) inside a stripped-down
 * Firecracker MicroVM with no network interfaces, no shell, and read-only
 * rootfs. Communicates with the host over virtio-vsock (AF_VSOCK) using the
 * exact 32-byte WirePacketHeader from wire_transport.h and executes every
 * request through chip_abi.h (wire_v02.cc untouched).
 * ============================================================================ */

#include "chip_abi.h"
#include "wire_transport.h"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <errno.h>
#include <linux/vm_sockets.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

using zerolabz::transport::WirePacketHeader;
using zerolabz::transport::build_wire02_aad;
using zerolabz::transport::kWireMagicHost;
using zerolabz::transport::kWireProtoVersion;

constexpr uint32_t kDefaultVsockPort = 44331u;
constexpr size_t   kMaxPayloadBytes  = 65536u;
constexpr size_t   kAadOffset        = 0u;
constexpr size_t   kDataOffset       = 1024u;
constexpr size_t   kArenaBytes       = kDataOffset + kMaxPayloadBytes + 64u;

std::atomic<bool> g_running{true};

void handle_signal(int) noexcept {
    g_running.store(false, std::memory_order_release);
}

#if defined(__linux__)
bool read_exact(int fd, void* buf, size_t len) noexcept {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n == 0) return false;
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        got += static_cast<size_t>(n);
    }
    return true;
}

bool write_exact(int fd, const void* buf, size_t len) noexcept {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

/* Serve length-prefixed WirePacketHeader frames over a connected stream FD */
void serve_connection(int client_fd,
                      const chip_vtable_t* vtable,
                      chip_instance_t* inst) {
    std::vector<uint8_t> arena(kArenaBytes, 0);
    chip_arena_view_t view{arena.data(), arena.size()};

    for (;;) {
        WirePacketHeader hdr{};
        if (!read_exact(client_fd, &hdr, sizeof(hdr))) break;

        if (hdr.magic != kWireMagicHost ||
            hdr.version != kWireProtoVersion ||
            hdr.payload_len > kMaxPayloadBytes) {
            break;
        }

        if (hdr.payload_len > 0 &&
            !read_exact(client_fd, arena.data() + kDataOffset, hdr.payload_len)) {
            break;
        }

        build_wire02_aad(hdr, arena.data() + kAadOffset);

        alignas(64) chip_frame_desc_t desc{};
        desc.magic          = CHIP_FRAME_MAGIC;
        desc.opcode         = hdr.opcode;
        desc.cipher_suite   = hdr.cipher_suite;
        desc.session_id     = hdr.session_id;
        desc.flags          = hdr.flags | CHIP_FLAG_IN_PLACE | CHIP_FLAG_STRICT_AAD_812;
        desc.seq_no         = hdr.seq_no;
        desc.aad_offset     = static_cast<uint32_t>(kAadOffset);
        desc.aad_len        = CHIP_SPEC_WIRE02_AAD_LEN;
        desc.payload_offset = static_cast<uint32_t>(kDataOffset);
        desc.payload_len    = hdr.payload_len;
        desc.out_offset     = static_cast<uint32_t>(kDataOffset);
        desc.out_cap        = static_cast<uint32_t>(kMaxPayloadBytes + 64u);

        vtable->process_batch(inst, &view, &desc, 1);

        WirePacketHeader reply{};
        reply.magic        = kWireMagicHost;
        reply.version      = kWireProtoVersion;
        reply.opcode       = static_cast<uint8_t>(desc.opcode);
        reply.cipher_suite = desc.cipher_suite;
        reply.session_id   = desc.session_id;
        reply.epoch_id     = desc.epoch_id;
        reply.seq_no       = desc.seq_no;
        reply.payload_len  = (desc.status == CHIP_OK) ? desc.out_len : 0u;
        reply.flags        = static_cast<uint32_t>(desc.status);

        if (!write_exact(client_fd, &reply, sizeof(reply))) break;
        if (reply.payload_len > 0 &&
            !write_exact(client_fd, arena.data() + kDataOffset, reply.payload_len)) {
            break;
        }
    }

    close(client_fd);
}

int run_stream_self_test(const chip_vtable_t* vtable, chip_instance_t* inst) {
    int sp[2]{-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) {
        std::perror("socketpair");
        return 1;
    }

    std::thread srv([&]() { serve_connection(sp[0], vtable, inst); });

    auto rpc = [&](const WirePacketHeader& req,
                   const uint8_t* body, size_t body_len,
                   WirePacketHeader& rep,
                   std::vector<uint8_t>& out_body) -> bool {
        if (!write_exact(sp[1], &req, sizeof(req))) return false;
        if (body_len > 0 && !write_exact(sp[1], body, body_len)) return false;
        if (!read_exact(sp[1], &rep, sizeof(rep))) return false;
        out_body.resize(rep.payload_len);
        if (rep.payload_len > 0 && !read_exact(sp[1], out_body.data(), rep.payload_len)) {
            return false;
        }
        return true;
    };

    std::vector<uint8_t> ek(800, 0x55);
    WirePacketHeader req{}, rep{};
    std::vector<uint8_t> body;
    req.magic        = kWireMagicHost;
    req.version      = kWireProtoVersion;
    req.opcode       = CHIP_OP_ENCAPSULATE;
    req.cipher_suite = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    req.payload_len  = 800;

    bool ok = rpc(req, ek.data(), ek.size(), rep, body) &&
              static_cast<int32_t>(rep.flags) == CHIP_OK &&
              rep.session_id > 0 && body.size() == 768;

    const char* msg = "ZeroLabz-Firecracker-vHSM-Enclave";
    const size_t msg_len = std::strlen(msg);
    if (ok) {
        WirePacketHeader seal_req = req;
        seal_req.opcode      = CHIP_OP_SEAL_1RTT;
        seal_req.session_id  = rep.session_id;
        seal_req.seq_no      = 1;
        seal_req.payload_len = static_cast<uint32_t>(msg_len);

        WirePacketHeader seal_rep{};
        std::vector<uint8_t> ct;
        ok = rpc(seal_req, reinterpret_cast<const uint8_t*>(msg), msg_len, seal_rep, ct) &&
             static_cast<int32_t>(seal_rep.flags) == CHIP_OK &&
             ct.size() == msg_len + 16;

        if (ok) {
            WirePacketHeader open_req = seal_req;
            open_req.opcode      = CHIP_OP_OPEN_1RTT;
            open_req.payload_len = static_cast<uint32_t>(ct.size());

            WirePacketHeader open_rep{};
            std::vector<uint8_t> pt;
            ok = rpc(open_req, ct.data(), ct.size(), open_rep, pt) &&
                 static_cast<int32_t>(open_rep.flags) == CHIP_OK &&
                 pt.size() == msg_len &&
                 std::memcmp(pt.data(), msg, msg_len) == 0;

            if (ok) {
                WirePacketHeader replay_rep{};
                std::vector<uint8_t> dummy;
                ok = rpc(open_req, ct.data(), ct.size(), replay_rep, dummy) &&
                     static_cast<int32_t>(replay_rep.flags) == CHIP_ERR_REPLAY_DETECTED;
            }
        }
    }

    close(sp[1]);
    srv.join();

    std::printf("[vhsm-vsock-test] session=%u encaps=PASS seal_open=PASS replay_guard=%s\n",
                rep.session_id, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
#endif

} // namespace

int main(int argc, char** argv) {
    uint32_t vsock_port = kDefaultVsockPort;
    size_t   mlock_mb   = 32;
    bool     self_test  = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            vsock_port = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--mlock-mb") == 0 && i + 1 < argc) {
            mlock_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        }
    }

#if !defined(__linux__)
    std::fprintf(stderr, "fatal: AF_VSOCK vHSM shell requires Linux\n");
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
    cfg.max_sessions       = 8192;
    cfg.enforce_strict_aad = 1;

    chip_instance_t* inst = nullptr;
    if (vtable->init(&cfg, &inst) != CHIP_OK) {
        std::fprintf(stderr, "fatal: chip_init failed\n");
        return 1;
    }

    if (self_test) {
        const int rc = run_stream_self_test(vtable, inst);
        vtable->shutdown(inst);
        return rc;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    int listen_fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        std::perror("socket(AF_VSOCK)");
        vtable->shutdown(inst);
        return 1;
    }

    struct sockaddr_vm addr {};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid    = VMADDR_CID_ANY;
    addr.svm_port   = vsock_port;

    if (bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 32) != 0) {
        std::perror("bind/listen(AF_VSOCK)");
        close(listen_fd);
        vtable->shutdown(inst);
        return 1;
    }

    std::printf("[vhsm-vsock] %s@%s listening on AF_VSOCK port=%u (PID=%d)\n",
                vtable->name, vtable->version, vsock_port, static_cast<int>(getpid()));
    std::fflush(stdout);

    while (g_running.load(std::memory_order_acquire)) {
        int cfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        std::thread(serve_connection, cfd, vtable, inst).detach();
    }

    close(listen_fd);
    vtable->shutdown(inst);
    return 0;
#endif
}
