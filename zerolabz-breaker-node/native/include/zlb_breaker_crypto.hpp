// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Self-contained deterministic cryptographic primitives
// (FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, constant-time compare, barrier zeroization)

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace zerolabz::breaker::crypto {

inline void secure_zeroize(void* ptr, std::size_t len) noexcept {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    asm volatile("" : : "r"(ptr) : "memory");
#endif
}

inline bool ct_equal(const uint8_t* a, const uint8_t* b, std::size_t len) noexcept {
    uint8_t diff = 0;
    for (std::size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

inline bool ct_equal_str(std::string_view a, std::string_view b) noexcept {
    const std::size_t max_len = a.size() > b.size() ? a.size() : b.size();
    uint8_t diff = (a.size() == b.size()) ? 0u : 1u;
    for (std::size_t i = 0; i < max_len; ++i) {
        const uint8_t ca = (i < a.size()) ? static_cast<uint8_t>(a[i]) : 0u;
        const uint8_t cb = (i < b.size()) ? static_cast<uint8_t>(b[i]) : 0u;
        diff |= static_cast<uint8_t>(ca ^ cb);
    }
    return diff == 0;
}

class Sha256 {
public:
    static constexpr std::size_t kDigestSize = 32;
    static constexpr std::size_t kBlockSize  = 64;

    Sha256() noexcept { reset(); }

    ~Sha256() noexcept {
        secure_zeroize(state_, sizeof(state_));
        secure_zeroize(buffer_, sizeof(buffer_));
    }

    void reset() noexcept {
        state_[0] = 0x6a09e667u;
        state_[1] = 0xbb67ae85u;
        state_[2] = 0x3c6ef372u;
        state_[3] = 0xa54ff53au;
        state_[4] = 0x510e527fu;
        state_[5] = 0x9b05688cu;
        state_[6] = 0x1f83d9abu;
        state_[7] = 0x5be0cd19u;
        bit_len_  = 0;
        buf_len_  = 0;
    }

    void update(const uint8_t* data, std::size_t len) noexcept {
        for (std::size_t i = 0; i < len; ++i) {
            buffer_[buf_len_++] = data[i];
            if (buf_len_ == kBlockSize) {
                transform(buffer_);
                bit_len_ += 512;
                buf_len_ = 0;
            }
        }
    }

    std::array<uint8_t, kDigestSize> finalize() noexcept {
        std::size_t i = buf_len_;
        if (buf_len_ < 56) {
            buffer_[i++] = 0x80;
            while (i < 56) buffer_[i++] = 0x00;
        } else {
            buffer_[i++] = 0x80;
            while (i < 64) buffer_[i++] = 0x00;
            transform(buffer_);
            std::memset(buffer_, 0, 56);
        }

        bit_len_ += static_cast<uint64_t>(buf_len_) * 8u;
        for (int j = 0; j < 8; ++j) {
            buffer_[63 - j] = static_cast<uint8_t>((bit_len_ >> (j * 8)) & 0xffu);
        }
        transform(buffer_);

        std::array<uint8_t, kDigestSize> out{};
        for (std::size_t k = 0; k < 8; ++k) {
            out[k * 4 + 0] = static_cast<uint8_t>((state_[k] >> 24) & 0xffu);
            out[k * 4 + 1] = static_cast<uint8_t>((state_[k] >> 16) & 0xffu);
            out[k * 4 + 2] = static_cast<uint8_t>((state_[k] >> 8) & 0xffu);
            out[k * 4 + 3] = static_cast<uint8_t>(state_[k] & 0xffu);
        }
        return out;
    }

    static std::array<uint8_t, kDigestSize> hash(const uint8_t* data, std::size_t len) noexcept {
        Sha256 ctx;
        ctx.update(data, len);
        return ctx.finalize();
    }

    static std::array<uint8_t, kDigestSize> hash_str(std::string_view s) noexcept {
        return hash(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    }

private:
    static constexpr uint32_t rotr(uint32_t x, uint32_t n) noexcept {
        return (x >> n) | (x << (32u - n));
    }

    void transform(const uint8_t block[64]) noexcept {
        static constexpr uint32_t kK[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffaU, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        uint32_t w[64];
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8)  |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];

        for (std::size_t i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + S1 + ch + kK[i] + w[i];
            const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;

            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
        secure_zeroize(w, sizeof(w));
    }

    uint32_t state_[8]{};
    uint8_t  buffer_[64]{};
    uint64_t bit_len_{0};
    std::size_t buf_len_{0};
};

inline std::array<uint8_t, 32> hmac_sha256(
    const uint8_t* key, std::size_t key_len,
    const uint8_t* msg, std::size_t msg_len) noexcept
{
    uint8_t key_block[64]{};
    if (key_len > 64) {
        auto kh = Sha256::hash(key, key_len);
        std::memcpy(key_block, kh.data(), 32);
    } else if (key_len > 0) {
        std::memcpy(key_block, key, key_len);
    }

    uint8_t ipad[64];
    uint8_t opad[64];
    for (std::size_t i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5cu);
    }

    Sha256 inner;
    inner.update(ipad, 64);
    inner.update(msg, msg_len);
    auto inner_hash = inner.finalize();

    Sha256 outer;
    outer.update(opad, 64);
    outer.update(inner_hash.data(), inner_hash.size());
    auto mac = outer.finalize();

    secure_zeroize(key_block, sizeof(key_block));
    secure_zeroize(ipad, sizeof(ipad));
    secure_zeroize(opad, sizeof(opad));
    secure_zeroize(inner_hash.data(), inner_hash.size());
    return mac;
}

} // namespace zerolabz::breaker::crypto
