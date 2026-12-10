#ifndef ZEROLABZ_WIRE_TRANSPORT_H
#define ZEROLABZ_WIRE_TRANSPORT_H

#include "chip_abi.h"

#include <cstdint>
#include <cstring>

namespace zerolabz::transport {

constexpr uint16_t kDefaultUdpPort   = 44330u;
constexpr uint32_t kWireMagicHost    = CHIP_FRAME_MAGIC; /* 0x5A4C5732 ("ZLW2") */
constexpr uint8_t  kWireProtoVersion = 2u;

struct WirePacketHeader {
    uint32_t magic;
    uint8_t  version;
    uint8_t  opcode;
    uint16_t cipher_suite;
    uint32_t session_id;
    uint32_t epoch_id;
    uint64_t seq_no;
    uint32_t payload_len;
    uint32_t flags;
};

static_assert(sizeof(WirePacketHeader) == 32, "WirePacketHeader must be exactly 32 bytes");

/* Bind only wire-invariant fields identical across SEAL and OPEN */
inline void build_wire02_aad(const WirePacketHeader& hdr,
                             uint8_t out_aad[CHIP_SPEC_WIRE02_AAD_LEN]) noexcept {
    static constexpr char kDomainTag[] = "SPEC-LATTICE-WIRE-02/UDP-AFXDP";
    std::memset(out_aad, 0, CHIP_SPEC_WIRE02_AAD_LEN);
    std::memcpy(out_aad, kDomainTag, sizeof(kDomainTag) - 1);
    std::memcpy(out_aad + 64, &hdr.magic,        sizeof(hdr.magic));
    std::memcpy(out_aad + 68, &hdr.version,      sizeof(hdr.version));
    std::memcpy(out_aad + 70, &hdr.cipher_suite, sizeof(hdr.cipher_suite));
    std::memcpy(out_aad + 72, &hdr.session_id,   sizeof(hdr.session_id));
    std::memcpy(out_aad + 76, &hdr.epoch_id,     sizeof(hdr.epoch_id));
    std::memcpy(out_aad + 80, &hdr.seq_no,       sizeof(hdr.seq_no));
}

} // namespace zerolabz::transport

#endif /* ZEROLABZ_WIRE_TRANSPORT_H */
