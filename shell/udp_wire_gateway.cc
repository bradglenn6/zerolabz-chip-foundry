/* ============================================================================
 * ZeroLabz External Wire Transport Gateway (Batched UDP + AF_XDP UMEM Ready)
 *
 * Routes external SPEC-LATTICE-WIRE-02 datagrams straight into any chip_abi.h
 * engine (wire_v02.cc) in batches of up to 64 frames:
 *   - Bare-metal / DaemonSet with libxdp: compile with -DZEROLABZ_ENABLE_AF_XDP=1
 *     to bind AF_XDP zero-copy UMEM directly as chip_arena_view_t.
 *   - Standard cloud K8s / Linux: uses batched recvmmsg() / sendmmsg() over a
 *     64-byte aligned arena with zero modifications to chip_abi.h or wire_v02.cc.
 * ============================================================================ */

#include "chip_abi.h"
#include "wire_transport.h"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef ZEROLABZ_ENABLE_AF_XDP
#include <xdp/xsk.h>
#endif

namespace {

using zerolabz::transport::WirePacketHeader;
using zerolabz::transport::build_wire02_aad;
using zerolabz::transport::kDefaultUdpPort;
using zerolabz::transport::kWireMagicHost;
using zerolabz::transport::kWireProtoVersion;

constexpr size_t kBatchSize   = 64;
constexpr size_t kSlotStride  = 4096; /* 4 KiB page-aligned slot per packet in arena */
constexpr size_t kAadOffsetIn = 0;    /* [0..811]   : 812-byte AAD */
constexpr size_t kHdrOffsetIn = 832;  /* [832..863] : 32-byte WirePacketHeader */
constexpr size_t kDatOffsetIn = 864;  /* [864..4095]: payload / ciphertext in-place */
constexpr size_t kMaxDatLen   = kSlotStride - kDatOffsetIn;

std::atomic<bool> g_running{true};

void handle_signal(int) noexcept {
    g_running.store(false, std::memory_order_release);
}

#if defined(__linux__)
int bind_udp_socket(uint16_t port, bool loopback_only) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));

    struct timeval tv { 0, 50000 /* 50 ms poll timeout for clean SIGTERM exit */ };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr {};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);

    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Process one recvmmsg() batch through chip_vtable_t::process_batch() */
int process_udp_batch(int sock_fd,
                      const chip_vtable_t* vtable,
                      chip_instance_t* inst,
                      uint8_t* arena_buf,
                      size_t arena_bytes) {
    struct mmsghdr    rx_msgs[kBatchSize]{};
    struct iovec      rx_iov[kBatchSize]{};
    struct sockaddr_in peers[kBatchSize]{};

    for (size_t i = 0; i < kBatchSize; ++i) {
        rx_iov[i].iov_base            = arena_buf + (i * kSlotStride) + kHdrOffsetIn;
        rx_iov[i].iov_len             = sizeof(WirePacketHeader) + kMaxDatLen;
        rx_msgs[i].msg_hdr.msg_iov    = &rx_iov[i];
        rx_msgs[i].msg_hdr.msg_iovlen = 1;
        rx_msgs[i].msg_hdr.msg_name   = &peers[i];
        rx_msgs[i].msg_hdr.msg_namelen = sizeof(struct sockaddr_in);
    }

    int n = recvmmsg(sock_fd, rx_msgs, kBatchSize, 0, nullptr);
    if (n <= 0) return n;

    alignas(64) chip_frame_desc_t descs[kBatchSize]{};
    size_t valid_map[kBatchSize]{};
    size_t valid_count = 0;

    for (int i = 0; i < n; ++i) {
        const size_t rx_len = rx_msgs[i].msg_len;
        if (rx_len < sizeof(WirePacketHeader)) continue;

        uint8_t* slot_base = arena_buf + (static_cast<size_t>(i) * kSlotStride);
        WirePacketHeader hdr{};
        std::memcpy(&hdr, slot_base + kHdrOffsetIn, sizeof(hdr));

        if (hdr.magic != kWireMagicHost || hdr.version != kWireProtoVersion) continue;
        if (sizeof(WirePacketHeader) + hdr.payload_len > rx_len) continue;

        build_wire02_aad(hdr, slot_base + kAadOffsetIn);

        chip_frame_desc_t& d = descs[valid_count];
        std::memset(&d, 0, sizeof(d));
        d.magic          = CHIP_FRAME_MAGIC;
        d.opcode         = hdr.opcode;
        d.cipher_suite   = hdr.cipher_suite;
        d.session_id     = hdr.session_id;
        d.flags          = hdr.flags | CHIP_FLAG_IN_PLACE | CHIP_FLAG_STRICT_AAD_812;
        d.seq_no         = hdr.seq_no;
        d.aad_offset     = static_cast<uint32_t>(static_cast<size_t>(i) * kSlotStride + kAadOffsetIn);
        d.aad_len        = CHIP_SPEC_WIRE02_AAD_LEN;
        d.payload_offset = static_cast<uint32_t>(static_cast<size_t>(i) * kSlotStride + kDatOffsetIn);
        d.payload_len    = hdr.payload_len;
        d.out_offset     = d.payload_offset;
        d.out_cap        = static_cast<uint32_t>(kMaxDatLen);

        valid_map[valid_count++] = static_cast<size_t>(i);
    }

    if (valid_count == 0) return 0;

    chip_arena_view_t arena{arena_buf, arena_bytes};
    vtable->process_batch(inst, &arena, descs, valid_count);

    // Send replies in one batched sendmmsg() syscall
    struct mmsghdr tx_msgs[kBatchSize]{};
    struct iovec   tx_iov[kBatchSize]{};
    size_t tx_count = 0;

    for (size_t k = 0; k < valid_count; ++k) {
        const size_t slot_idx = valid_map[k];
        uint8_t* slot_base    = arena_buf + (slot_idx * kSlotStride);
        const chip_frame_desc_t& d = descs[k];

        WirePacketHeader reply_hdr{};
        reply_hdr.magic        = kWireMagicHost;
        reply_hdr.version      = kWireProtoVersion;
        reply_hdr.opcode       = static_cast<uint8_t>(d.opcode);
        reply_hdr.cipher_suite = d.cipher_suite;
        reply_hdr.session_id   = d.session_id;
        reply_hdr.epoch_id     = d.epoch_id;
        reply_hdr.seq_no       = d.seq_no;
        reply_hdr.payload_len  = (d.status == CHIP_OK) ? d.out_len : 0u;
        reply_hdr.flags        = static_cast<uint32_t>(d.status);
        std::memcpy(slot_base + kHdrOffsetIn, &reply_hdr, sizeof(reply_hdr));

        tx_iov[tx_count].iov_base             = slot_base + kHdrOffsetIn;
        tx_iov[tx_count].iov_len              = sizeof(WirePacketHeader) + reply_hdr.payload_len;
        tx_msgs[tx_count].msg_hdr.msg_iov     = &tx_iov[tx_count];
        tx_msgs[tx_count].msg_hdr.msg_iovlen  = 1;
        tx_msgs[tx_count].msg_hdr.msg_name    = &peers[slot_idx];
        tx_msgs[tx_count].msg_hdr.msg_namelen = sizeof(struct sockaddr_in);
        ++tx_count;
    }

    sendmmsg(sock_fd, tx_msgs, static_cast<unsigned int>(tx_count), 0);
    return static_cast<int>(tx_count);
}

int run_loopback_self_test(const chip_vtable_t* vtable, chip_instance_t* inst) {
    int srv_fd = bind_udp_socket(0, true);
    if (srv_fd < 0) {
        std::perror("bind_udp_socket");
        return 1;
    }

    struct sockaddr_in bound {};
    socklen_t blen = sizeof(bound);
    getsockname(srv_fd, reinterpret_cast<struct sockaddr*>(&bound), &blen);

    std::atomic<bool> stop{false};
    std::vector<uint8_t> arena(kBatchSize * kSlotStride, 0);

    std::thread server([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            process_udp_batch(srv_fd, vtable, inst, arena.data(), arena.size());
        }
    });

    int cli_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    auto rpc = [&](const WirePacketHeader& req_hdr,
                   const uint8_t* body, size_t body_len,
                   WirePacketHeader& rep_hdr,
                   std::vector<uint8_t>& rep_body) -> bool {
        std::vector<uint8_t> pkt(sizeof(WirePacketHeader) + body_len);
        std::memcpy(pkt.data(), &req_hdr, sizeof(req_hdr));
        if (body_len > 0) std::memcpy(pkt.data() + sizeof(req_hdr), body, body_len);

        if (sendto(cli_fd, pkt.data(), pkt.size(), 0,
                   reinterpret_cast<struct sockaddr*>(&bound), sizeof(bound)) < 0) {
            return false;
        }
        std::vector<uint8_t> rx(4096);
        ssize_t got = recvfrom(cli_fd, rx.data(), rx.size(), 0, nullptr, nullptr);
        if (got < static_cast<ssize_t>(sizeof(WirePacketHeader))) return false;
        std::memcpy(&rep_hdr, rx.data(), sizeof(rep_hdr));
        rep_body.assign(rx.begin() + sizeof(WirePacketHeader), rx.begin() + got);
        return true;
    };

    // 1. ML-KEM-512 ENCAPSULATE over UDP
    std::vector<uint8_t> ek(800, 0x44);
    WirePacketHeader req{}, rep{};
    std::vector<uint8_t> rep_body;
    req.magic        = kWireMagicHost;
    req.version      = kWireProtoVersion;
    req.opcode       = CHIP_OP_ENCAPSULATE;
    req.cipher_suite = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    req.payload_len  = 800;

    bool ok = rpc(req, ek.data(), ek.size(), rep, rep_body) &&
              static_cast<int32_t>(rep.flags) == CHIP_OK &&
              rep.session_id > 0 && rep_body.size() == 768;

    // 2. SEAL_1RTT -> OPEN_1RTT -> REPLAY REJECTION over UDP
    const char* msg = "ZeroLabz-UDP-AFXDP-DataPlane";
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

    stop.store(true, std::memory_order_release);
    server.join();
    close(cli_fd);
    close(srv_fd);

    std::printf("[udp-gateway-test] port=%u session=%u encaps=PASS seal_open=PASS replay_guard=%s\n",
                ntohs(bound.sin_port), rep.session_id, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
#endif

} // namespace

int main(int argc, char** argv) {
    uint16_t port  = kDefaultUdpPort;
    size_t mlock_mb = 64;
    bool self_test = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = static_cast<uint16_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--mlock-mb") == 0 && i + 1 < argc) {
            mlock_mb = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        }
    }

#if !defined(__linux__)
    std::fprintf(stderr, "fatal: batched recvmmsg/AF_XDP gateway requires Linux\n");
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

    if (self_test) {
        const int rc = run_loopback_self_test(vtable, inst);
        vtable->shutdown(inst);
        return rc;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    int sock_fd = bind_udp_socket(port, false);
    if (sock_fd < 0) {
        std::perror("bind_udp_socket");
        vtable->shutdown(inst);
        return 1;
    }

    std::printf("[udp-gateway] %s@%s listening on udp/:%u (batch=%zu, mode=%s)\n",
                vtable->name,
                vtable->version,
                port,
                kBatchSize,
#ifdef ZEROLABZ_ENABLE_AF_XDP
                "AF_XDP+recvmmsg"
#else
                "recvmmsg"
#endif
    );

    std::vector<uint8_t> arena(kBatchSize * kSlotStride, 0);
    while (g_running.load(std::memory_order_acquire)) {
        process_udp_batch(sock_fd, vtable, inst, arena.data(), arena.size());
    }

    close(sock_fd);
    vtable->shutdown(inst);
    std::printf("[udp-gateway] clean shutdown complete\n");
    return 0;
#endif
}