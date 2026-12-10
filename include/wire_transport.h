#ifndef ZEROLABZ_WIRE_TRANSPORT_H
#define ZEROLABZ_WIRE_TRANSPORT_H

/* ============================================================================
 * ZeroLabz SPEC-LATTICE-WIRE-02 — External UDP / AF_XDP Wire Framing (32 B)
 *
 * Sits immediately after the UDP header (default port 44330).
 * The leading 4-byte magic ("ZLW2") is inspected in eBPF XDP at the NIC driver
 * so unauthorized or malformed packets are dropped (XDP_DROP) before sk_buff
 * allocation, while valid packets redirect straight into AF_XDP UMEM.
 * ============================================================================ */

#include "chip_abi.h"

#include <cstdint>
#include <cstring>

namespace zerolabz::transport {

constexpr uint16_t kDefaultUdpPort   = 44330u;
constexpr uint32_t kWireMagicHost    = CHIP_FRAME_MAGIC; /* 0x5A4C5732 ("ZLW2") */
constexpr uint8_t  kWireProtoVersion = 2u;

/* Fixed 32-byte little-endian wire header (naturally aligned, zero padding) */
struct WirePacketHeader {
    uint32_t magic;        /* Must equal kWireMagicHost ("ZLW2") */
    uint8_t  version;      /* Must equal kWireProtoVersion (2) */
    uint8_t  opcode;       /* chip_opcode_t (low 8 bits) */
    uint16_t cipher_suite; /* chip_cipher_suite_t */
    uint32_t session_id;   /* Chip-local opaque session handle */
    uint32_t epoch_id;     /* Active ML-KEM-512 epoch */
    uint64_t seq_no;       /* Monotonic anti-replay sequence number */
    uint32_t payload_len;  /* Bytes following this 32-byte header */
    uint32_t flags;        /* CHIP_FLAG_* bitmask */
};

static_assert(sizeof(WirePacketHeader) == 32, "WirePacketHeader must be exactly 32 bytes");

/* Deterministically bind the 32-byte wire header into the strict 812-byte AAD */
inline void build_wire02_aad(const WirePacketHeader& hdr,
                             uint8_t out_aad[CHIP_SPEC_WIRE02_AAD_LEN]) noexcept {
    static constexpr char kDomainTag[] = "SPEC-LATTICE-WIRE-02/UDP-AFXDP";
    std::memset(out_aad, 0, CHIP_SPEC_WIRE02_AAD_LEN);
    std::memcpy(out_aad, kDomainTag, sizeof(kDomainTag) - 1);
    std::memcpy(out_aad + 64, &hdr, sizeof(WirePacketHeader));
}

} // namespace zerolabz::transport

#endif /* ZEROLABZ_WIRE_TRANSPORT_H */
