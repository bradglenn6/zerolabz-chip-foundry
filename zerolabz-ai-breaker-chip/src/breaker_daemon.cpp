// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Standalone AI Circuit Breaker Daemon Shell
// Hosts the lock-free /dev/shm IPC slot and loopback OpenMetrics + Bearer-authenticated control plane.

#include "zlb_breaker_chip.hpp"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

std::atomic<bool> g_running{true};

void handle_signal(int) noexcept {
    g_running.store(false, std::memory_order_release);
}

bool read_os_entropy(std::array<uint8_t, 32>& out) {
#if !defined(_WIN32)
    std::ifstream urandom("/dev/urandom", std::ios::binary);
    if (!urandom) return false;
    urandom.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    return urandom.gcount() == static_cast<std::streamsize>(out.size());
#else
    return false;
#endif
}

std::string read_token_file(const std::string& path) {
    std::ifstream in(path);
    std::string token;
    if (in) {
        std::getline(in, token);
        while (!token.empty() && (token.back() == '\r' || token.back() == '\n' || token.back() == ' ')) {
            token.pop_back();
        }
    }
    return token;
}

std::string extract_bearer_token(const std::string& raw_http) {
    const std::string needle = "Authorization: Bearer ";
    const auto pos = raw_http.find(needle);
    if (pos == std::string::npos) return {};
    const auto start = pos + needle.size();
    const auto end = raw_http.find_first_of("\r\n", start);
    return (end == std::string::npos) ? raw_http.substr(start) : raw_http.substr(start, end - start);
}

#if !defined(_WIN32)
void run_control_http_server(
    zerolabz::breaker::BreakerChip& chip,
    ZlbShmSlot* slot,
    uint16_t port,
    bool loopback_only)
{
    const int srv = ::socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return;

    int opt = 1;
    ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);

    if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 || ::listen(srv, 16) < 0) {
        ::close(srv);
        return;
    }

    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    ::setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (g_running.load(std::memory_order_acquire)) {
        const int client = ::accept(srv, nullptr, nullptr);
        if (client < 0) continue;

        char buf[4096]{};
        const ssize_t n = ::recv(client, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            std::string req(buf, static_cast<std::size_t>(n));
            std::string status = "404 Not Found";
            std::string content_type = "text/plain";
            std::string body = "not found\n";

            if (req.rfind("GET /healthz", 0) == 0) {
                status = "200 OK";
                body = "ok\n";
            } else if (req.rfind("GET /readyz", 0) == 0) {
                const auto m = chip.metrics();
                if (m.state == ZLB_STATE_CLOSED) {
                    status = "200 OK";
                    body = "ready\n";
                } else {
                    status = "503 Service Unavailable";
                    body = "tripped\n";
                }
            } else if (req.rfind("GET /metrics", 0) == 0) {
                status = "200 OK";
                content_type = "application/openmetrics-text; version=1.0.0; charset=utf-8";
                body = chip.render_openmetrics();
            } else if (req.rfind("POST /v1/trip", 0) == 0) {
                const auto token = extract_bearer_token(req);
                if (chip.operator_trip(token, false)) {
                    const auto m = chip.metrics();
                    if (slot) {
                        slot->published_epoch.store(m.active_epoch, std::memory_order_release);
                        slot->published_state.store(static_cast<uint32_t>(m.state), std::memory_order_release);
                    }
                    status = "200 OK";
                    body = "tripped\n";
                } else {
                    status = "401 Unauthorized";
                    body = "unauthorized\n";
                }
            } else if (req.rfind("POST /v1/reset", 0) == 0) {
                const auto token = extract_bearer_token(req);
                std::array<uint8_t, 32> fresh_key{};
                if (read_os_entropy(fresh_key) &&
                    chip.operator_reset(token, fresh_key, zerolabz::breaker::BreakerChip::monotonic_now_ns(), false))
                {
                    zerolabz::breaker::crypto::secure_zeroize(fresh_key.data(), fresh_key.size());
                    const auto m = chip.metrics();
                    if (slot) {
                        slot->published_epoch.store(m.active_epoch, std::memory_order_release);
                        slot->published_state.store(static_cast<uint32_t>(m.state), std::memory_order_release);
                    }
                    status = "200 OK";
                    body = "reset\n";
                } else {
                    zerolabz::breaker::crypto::secure_zeroize(fresh_key.data(), fresh_key.size());
                    status = "401 Unauthorized";
                    body = "unauthorized or locked out\n";
                }
            }

            std::string resp =
                "HTTP/1.1 " + status + "\r\n"
                "Content-Type: " + content_type + "\r\n"
                "Content-Length: " + std::to_string(body.size()) + "\r\n"
                "Connection: close\r\n\r\n" + body;
            (void)::send(client, resp.data(), resp.size(), 0);
        }
        ::close(client);
    }
    ::close(srv);
}
#endif

} // namespace

int main(int argc, char** argv) {
    std::string shm_name = "/zlb_ai_breaker_v1";
    std::string control_token_file;
    uint16_t metrics_port = 9092;
    bool metrics_loopback = true;
    uint64_t max_tokens = 100000;
    uint64_t max_tools = 64;
    uint64_t watchdog_ms = 0;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--shm-name" && i + 1 < argc) shm_name = argv[++i];
        else if (arg == "--control-token-file" && i + 1 < argc) control_token_file = argv[++i];
        else if (arg == "--metrics-port" && i + 1 < argc) metrics_port = static_cast<uint16_t>(std::stoul(argv[++i]));
        else if (arg == "--metrics-loopback") metrics_loopback = true;
        else if (arg == "--metrics-bind-all") metrics_loopback = false;
        else if (arg == "--max-tokens" && i + 1 < argc) max_tokens = std::stoull(argv[++i]);
        else if (arg == "--max-tools" && i + 1 < argc) max_tools = std::stoull(argv[++i]);
        else if (arg == "--watchdog-ms" && i + 1 < argc) watchdog_ms = std::stoull(argv[++i]);
    }

    std::array<uint8_t, 32> initial_key{};
    if (!read_os_entropy(initial_key)) {
        std::cerr << "[zlb-breaker] fatal: failed to read OS CSPRNG entropy\n";
        return 1;
    }

    std::string control_token = control_token_file.empty() ? "" : read_token_file(control_token_file);

    zerolabz::breaker::BreakerPolicy policy{};
    policy.max_tokens_per_epoch     = max_tokens;
    policy.max_tool_calls_per_epoch = max_tools;
    policy.watchdog_timeout_ns      = watchdog_ms * 1000000ull;

    zerolabz::breaker::BreakerChip chip(
        policy, initial_key, control_token, zerolabz::breaker::BreakerChip::monotonic_now_ns());
    zerolabz::breaker::crypto::secure_zeroize(initial_key.data(), initial_key.size());
    if (!control_token.empty()) {
        zerolabz::breaker::crypto::secure_zeroize(control_token.data(), control_token.size());
    }

    chip.register_disconnect_hook([](ZlbTripReason reason, uint64_t burned_epoch, ZlbBreakerState st) {
        std::cerr << "[zlb-breaker] DISCONNECT TRIPPED reason=" << static_cast<uint32_t>(reason)
                  << " burned_epoch=" << burned_epoch
                  << " state=" << static_cast<uint32_t>(st) << "\n";
    });

#if !defined(_WIN32)
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    const int fd = ::shm_open(shm_name.c_str(), O_CREAT | O_RDWR, 0600);
    if (fd < 0 || ::ftruncate(fd, static_cast<off_t>(sizeof(ZlbShmSlot))) != 0) {
        std::cerr << "[zlb-breaker] fatal: failed to create shm " << shm_name << "\n";
        return 1;
    }

    void* ptr = ::mmap(nullptr, sizeof(ZlbShmSlot), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        return 1;
    }

    auto* slot = new (ptr) ZlbShmSlot{};
    slot->abi_magic   = ZLB_BREAKER_ABI_MAGIC;
    slot->abi_version = ZLB_BREAKER_ABI_VERSION;
    slot->chip_pid    = static_cast<uint64_t>(::getpid());
    slot->published_epoch.store(1, std::memory_order_release);
    slot->published_state.store(static_cast<uint32_t>(ZLB_STATE_CLOSED), std::memory_order_release);
    slot->doorbell.store(ZLB_DOORBELL_IDLE, std::memory_order_release);

    std::thread http_thread(run_control_http_server, std::ref(chip), slot, metrics_port, metrics_loopback);

    std::cout << "[zlb-breaker] armed shm=" << shm_name
              << " metrics_port=" << metrics_port
              << " mlock=" << (chip.metrics().latch_key_os_locked ? "locked" : "best-effort") << "\n";

    while (g_running.load(std::memory_order_acquire)) {
        if (slot->doorbell.load(std::memory_order_acquire) == ZLB_DOORBELL_REQ_READY) {
            const ZlbBreakerRequest req = slot->request;
            const ZlbBreakerResponse resp = chip.evaluate(req, zerolabz::breaker::BreakerChip::monotonic_now_ns());
            slot->response = resp;
            slot->published_epoch.store(resp.active_epoch, std::memory_order_release);
            slot->published_state.store(resp.state, std::memory_order_release);
            slot->doorbell.store(ZLB_DOORBELL_RESP_READY, std::memory_order_release);
        } else {
            std::this_thread::yield();
        }
    }

    slot->doorbell.store(ZLB_DOORBELL_SHUTDOWN, std::memory_order_release);
    if (http_thread.joinable()) http_thread.join();
    ::munmap(ptr, sizeof(ZlbShmSlot));
    ::close(fd);
    ::shm_unlink(shm_name.c_str());
#endif
    return 0;
}
