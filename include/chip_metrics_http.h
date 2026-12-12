#ifndef ZEROLABZ_CHIP_METRICS_HTTP_H
#define ZEROLABZ_CHIP_METRICS_HTTP_H

/* ============================================================================
 * Zero-Dependency Linux Control & OpenMetrics HTTP Server (Port 9091)
 *
 * Endpoints:
 *   GET     /healthz          -> Kubernetes livenessProbe  (200 ok)
 *   GET     /readyz           -> Kubernetes readinessProbe (200 ready)
 *   GET     /metrics          -> OpenMetrics / Prometheus scrape from chip_metrics_t
 *   POST    /v1/rotate-epoch  -> Live ML-KEM epoch rotation (optional Bearer auth)
 *   OPTIONS *                 -> CORS preflight (only when allow_cors=true)
 * ============================================================================ */

#include "chip_abi.h"

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>

#if defined(__linux__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace zerolabz::control {

inline bool load_control_token_file(const std::string& path, std::string& out_token) {
    out_token.clear();
    std::ifstream ifs(path, std::ios::in | std::ios::binary);
    if (!ifs.is_open()) return false;
    std::string line;
    std::getline(ifs, line);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ' || line.back() == '\t')) {
        line.pop_back();
    }
    if (line.empty()) return false;
    out_token = std::move(line);
    return true;
}

class MetricsHttpServer {
public:
    MetricsHttpServer() = default;
    ~MetricsHttpServer() { stop(); }

    MetricsHttpServer(const MetricsHttpServer&)            = delete;
    MetricsHttpServer& operator=(const MetricsHttpServer&) = delete;

    bool start(uint16_t port,
               const chip_vtable_t* vtable,
               chip_instance_t* inst,
               bool loopback_only = false,
               bool allow_cors = false,
               std::string control_token = {}) {
#if !defined(__linux__)
        (void)port; (void)vtable; (void)inst; (void)loopback_only; (void)allow_cors; (void)control_token;
        return false;
#else
        if (port == 0 || !vtable || !inst) return false;

        listen_fd_ = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) return false;

        int one = 1;
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

        struct sockaddr_in addr {};
        addr.sin_family      = AF_INET;
        addr.sin_port        = htons(port);
        addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);

        if (bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd_, 16) != 0) {
            close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }

        struct sockaddr_in bound {};
        socklen_t blen = sizeof(bound);
        if (getsockname(listen_fd_, reinterpret_cast<struct sockaddr*>(&bound), &blen) == 0) {
            bound_port_ = ntohs(bound.sin_port);
        }

        vtable_        = vtable;
        inst_          = inst;
        allow_cors_    = allow_cors;
        control_token_ = std::move(control_token);
        running_.store(true, std::memory_order_release);
        thread_ = std::thread([this]() { serve_loop(); });
        return true;
#endif
    }

    void stop() {
#if defined(__linux__)
        if (!running_.exchange(false, std::memory_order_acq_rel)) return;
        if (listen_fd_ >= 0) {
            shutdown(listen_fd_, SHUT_RDWR);
            close(listen_fd_);
            listen_fd_ = -1;
        }
        if (thread_.joinable()) thread_.join();
        if (!control_token_.empty()) {
            volatile char* p = control_token_.data();
            for (size_t i = 0; i < control_token_.size(); ++i) p[i] = 0;
            control_token_.clear();
        }
#endif
    }

    uint16_t bound_port() const noexcept { return bound_port_; }

private:
#if defined(__linux__)
    static bool ct_equal(const std::string& a, const std::string& b) noexcept {
        if (a.size() != b.size()) return false;
        unsigned char diff = 0;
        for (size_t i = 0; i < a.size(); ++i) {
            diff |= static_cast<unsigned char>(a[i] ^ b[i]);
        }
        return diff == 0;
    }

    bool is_authorized(const char* req, size_t req_len) const noexcept {
        if (control_token_.empty()) return true;

        std::string_view sv(req, req_len);
        size_t pos = 0;
        while (pos < sv.size()) {
            size_t eol = sv.find("\r\n", pos);
            if (eol == std::string_view::npos) eol = sv.size();
            std::string_view line = sv.substr(pos, eol - pos);
            pos = (eol < sv.size()) ? (eol + 2) : sv.size();

            if (line.size() > 14) {
                // Case-insensitive match for "authorization:"
                const char* prefix = "authorization:";
                bool match = true;
                for (size_t i = 0; i < 14; ++i) {
                    if (std::tolower(static_cast<unsigned char>(line[i])) != prefix[i]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    size_t vpos = 14;
                    while (vpos < line.size() && (line[vpos] == ' ' || line[vpos] == '\t')) ++vpos;
                    std::string_view val = line.substr(vpos);
                    if (val.size() > 7 &&
                        (val[0] == 'B' || val[0] == 'b') &&
                        (val[1] == 'e' || val[1] == 'E') &&
                        (val[2] == 'a' || val[2] == 'A') &&
                        (val[3] == 'r' || val[3] == 'R') &&
                        (val[4] == 'e' || val[4] == 'E') &&
                        (val[5] == 'r' || val[5] == 'R') &&
                        val[6] == ' ') {
                        std::string candidate(val.substr(7));
                        while (!candidate.empty() && (candidate.back() == ' ' || candidate.back() == '\t')) {
                            candidate.pop_back();
                        }
                        return ct_equal(candidate, control_token_);
                    }
                }
            }
        }
        return false;
    }

    void send_response(int fd,
                       const char* status,
                       const char* content_type,
                       const std::string& body,
                       const char* extra_hdrs = "") const {
        const char* cors_hdrs = allow_cors_
            ? "Access-Control-Allow-Origin: *\r\n"
              "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
              "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
            : "";

        char hdr[640];
        int n = std::snprintf(
            hdr, sizeof(hdr),
            "HTTP/1.1 %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %zu\r\n"
            "%s%s"
            "Connection: close\r\n\r\n",
            status, content_type, body.size(), cors_hdrs, extra_hdrs ? extra_hdrs : "");
        if (n > 0) {
            const size_t hdr_len = static_cast<size_t>(n) < sizeof(hdr) ? static_cast<size_t>(n) : (sizeof(hdr) - 1);
            (void)send(fd, hdr, hdr_len, MSG_NOSIGNAL);
            if (!body.empty()) {
                (void)send(fd, body.data(), body.size(), MSG_NOSIGNAL);
            }
        }
    }

    std::string render_openmetrics() const {
        chip_metrics_t m{};
        vtable_->metrics(inst_, &m);

        char buf[4096];
        int n = std::snprintf(
            buf, sizeof(buf),
            "# HELP zerolabz_chip_frames_processed_total Total frames processed by software chip\n"
            "# TYPE zerolabz_chip_frames_processed_total counter\n"
            "zerolabz_chip_frames_processed_total{chip=\"%s\",version=\"%s\"} %llu\n"
            "# HELP zerolabz_chip_frames_auth_failed_total Total frames rejected by AEAD or barrier auth\n"
            "# TYPE zerolabz_chip_frames_auth_failed_total counter\n"
            "zerolabz_chip_frames_auth_failed_total{chip=\"%s\"} %llu\n"
            "# HELP zerolabz_chip_frames_replay_dropped_total Total frames dropped by two-phase anti-replay\n"
            "# TYPE zerolabz_chip_frames_replay_dropped_total counter\n"
            "zerolabz_chip_frames_replay_dropped_total{chip=\"%s\"} %llu\n"
            "# HELP zerolabz_chip_frames_oob_rejected_total Total malformed out-of-bounds descriptors rejected\n"
            "# TYPE zerolabz_chip_frames_oob_rejected_total counter\n"
            "zerolabz_chip_frames_oob_rejected_total{chip=\"%s\"} %llu\n"
            "# HELP zerolabz_chip_epoch_rotations_total Total ML-KEM epoch rotations performed\n"
            "# TYPE zerolabz_chip_epoch_rotations_total counter\n"
            "zerolabz_chip_epoch_rotations_total{chip=\"%s\"} %llu\n"
            "# HELP zerolabz_chip_active_epoch Current active ML-KEM epoch ID\n"
            "# TYPE zerolabz_chip_active_epoch gauge\n"
            "zerolabz_chip_active_epoch{chip=\"%s\"} %u\n"
            "# HELP zerolabz_chip_active_sessions Active 1-RTT sessions in chip-private memory\n"
            "# TYPE zerolabz_chip_active_sessions gauge\n"
            "zerolabz_chip_active_sessions{chip=\"%s\"} %u\n"
            "# HELP zerolabz_chip_locked_secret_bytes Page-aligned mlock secret bytes held by chip\n"
            "# TYPE zerolabz_chip_locked_secret_bytes gauge\n"
            "zerolabz_chip_locked_secret_bytes{chip=\"%s\"} %llu\n"
            "# EOF\n",
            vtable_->name, vtable_->version, static_cast<unsigned long long>(m.frames_processed),
            vtable_->name, static_cast<unsigned long long>(m.frames_auth_failed),
            vtable_->name, static_cast<unsigned long long>(m.frames_replay_dropped),
            vtable_->name, static_cast<unsigned long long>(m.frames_oob_rejected),
            vtable_->name, static_cast<unsigned long long>(m.epoch_rotations),
            vtable_->name, m.active_epoch_id,
            vtable_->name, m.active_sessions,
            vtable_->name, static_cast<unsigned long long>(m.locked_secret_bytes));
        if (n <= 0) return std::string{};
        const size_t written = static_cast<size_t>(n) < sizeof(buf) ? static_cast<size_t>(n) : (sizeof(buf) - 1);
        return std::string(buf, written);
    }

    void handle_client(int cfd) const {
        struct timeval tv { 1, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        char req[2048]{};
        ssize_t got = recv(cfd, req, sizeof(req) - 1, 0);
        if (got <= 0) {
            close(cfd);
            return;
        }
        const size_t req_len = static_cast<size_t>(got);

        if (allow_cors_ && std::strncmp(req, "OPTIONS ", 8) == 0) {
            send_response(cfd, "204 No Content", "text/plain", "");
        } else if (std::strncmp(req, "GET /healthz", 12) == 0) {
            send_response(cfd, "200 OK", "text/plain", "ok\n");
        } else if (std::strncmp(req, "GET /readyz", 11) == 0) {
            send_response(cfd, "200 OK", "text/plain", "ready\n");
        } else if (std::strncmp(req, "GET /metrics", 12) == 0) {
            send_response(cfd, "200 OK",
                          "application/openmetrics-text; version=1.0.0; charset=utf-8",
                          render_openmetrics());
        } else if (std::strncmp(req, "POST /v1/rotate-epoch", 21) == 0) {
            if (!is_authorized(req, req_len)) {
                send_response(cfd, "401 Unauthorized", "application/json",
                              "{\"error\":\"unauthorized\"}\n",
                              "WWW-Authenticate: Bearer\r\n");
            } else {
                uint32_t next_epoch = 0;
                if (vtable_->rotate_epoch(inst_, &next_epoch) == CHIP_OK) {
                    char body[64];
                    std::snprintf(body, sizeof(body), "{\"active_epoch\":%u}\n", next_epoch);
                    send_response(cfd, "200 OK", "application/json", body);
                } else {
                    send_response(cfd, "500 Internal Server Error", "application/json",
                                  "{\"error\":\"rotation_failed\"}\n");
                }
            }
        } else {
            send_response(cfd, "404 Not Found", "text/plain", "not found\n");
        }
        close(cfd);
    }

    void serve_loop() {
        while (running_.load(std::memory_order_acquire)) {
            struct pollfd pfd { listen_fd_, POLLIN, 0 };
            int r = poll(&pfd, 1, 100);
            if (r <= 0) continue;
            int cfd = accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                handle_client(cfd);
            }
        }
    }
#endif

    int                  listen_fd_{-1};
    uint16_t             bound_port_{0};
    bool                 allow_cors_{false};
    std::string          control_token_;
    const chip_vtable_t* vtable_{nullptr};
    chip_instance_t*     inst_{nullptr};
    std::atomic<bool>    running_{false};
    std::thread          thread_;
};

} // namespace zerolabz::control

#endif /* ZEROLABZ_CHIP_METRICS_HTTP_H */
