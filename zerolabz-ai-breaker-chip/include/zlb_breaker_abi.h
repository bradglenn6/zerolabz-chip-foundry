// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Deterministic Generative Intelligence Circuit Breaker ABI
// Stable C/C++20 shared-memory and IPC framing with compile-time ABI drift guards.

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#include <atomic>
extern "C" {
#endif

#define ZLB_BREAKER_ABI_MAGIC   0x5A4C424Bu /* "ZLBK" */
#define ZLB_BREAKER_ABI_VERSION 1u

typedef enum ZlbBreakerState {
    ZLB_STATE_CLOSED       = 0u, /* Conducting: AI frames permitted if invariants pass */
    ZLB_STATE_TRIPPED_OPEN = 1u, /* Disconnected: epoch burned, key zeroized; requires out-of-band reset */
    ZLB_STATE_LOCKED_OUT   = 2u  /* Hard lockout: max trips or canary tamper; requires admin override/restart */
} ZlbBreakerState;

typedef enum ZlbTripReason {
    ZLB_TRIP_NONE                 = 0u,
    ZLB_TRIP_MANUAL_OPERATOR      = 1u,
    ZLB_TRIP_TOKEN_BUDGET         = 2u,
    ZLB_TRIP_TOOL_CALL_BUDGET     = 3u,
    ZLB_TRIP_FORBIDDEN_CAPABILITY = 4u,
    ZLB_TRIP_BARRIER_VIOLATION    = 5u,
    ZLB_TRIP_CANARY_EXFILTRATION  = 6u,
    ZLB_TRIP_WATCHDOG_EXPIRED     = 7u,
    ZLB_TRIP_ABI_TAMPER           = 8u,
    ZLB_TRIP_RATE_BURST           = 9u
} ZlbTripReason;

typedef enum ZlbDecision {
    ZLB_DECISION_DENY_DISCONNECTED = 0u,
    ZLB_DECISION_ALLOW_WITH_PERMIT = 1u
} ZlbDecision;

/* Deterministic capability bitmask — any requested bit outside allowed_caps_mask trips immediately */
typedef enum ZlbCapabilityFlags {
    ZLB_CAP_NONE             = 0u,
    ZLB_CAP_INFERENCE_TEXT   = (1u << 0),
    ZLB_CAP_TOOL_READ        = (1u << 1),
    ZLB_CAP_TOOL_WRITE       = (1u << 2),
    ZLB_CAP_NET_EGRESS       = (1u << 3),
    ZLB_CAP_EXEC_SHELL       = (1u << 4),
    ZLB_CAP_KEY_MATERIAL     = (1u << 5),
    ZLB_CAP_AGENT_SPAWN      = (1u << 6),
    ZLB_CAP_EXTERNAL_WEBHOOK = (1u << 7)
} ZlbCapabilityFlags;

/* Doorbell states for lock-free /dev/shm IPC slot */
typedef enum ZlbDoorbellState {
    ZLB_DOORBELL_IDLE       = 0u,
    ZLB_DOORBELL_REQ_READY  = 1u,
    ZLB_DOORBELL_RESP_READY = 2u,
    ZLB_DOORBELL_SHUTDOWN   = 3u
} ZlbDoorbellState;

/*
 * Cache-line aligned request frame (exact size: 128 bytes).
 * Sent by any generative intelligence runtime (LLM worker, MCP host, agent loop)
 * before inference egress, token streaming, or tool execution.
 */
typedef struct
#ifdef __cplusplus
alignas(64)
#else
_Alignas(64)
#endif
ZlbBreakerRequest {
    uint32_t magic;              /* Must equal ZLB_BREAKER_ABI_MAGIC */
    uint32_t abi_version;        /* Must equal ZLB_BREAKER_ABI_VERSION */
    uint64_t seq;                /* Monotonic request sequence number */
    uint64_t expected_epoch;     /* Caller's current breaker epoch (0 = query/sync only if flag set) */
    uint64_t session_id;         /* Generative session / agent worker ID */
    uint32_t requested_caps;     /* Bitmask of ZlbCapabilityFlags */
    uint32_t flags;              /* Reserved / request flags */
    uint64_t token_delta;        /* Tokens requested in this frame */
    uint64_t tool_call_delta;    /* Tool invocations requested in this frame */
    int64_t  barrier_margin_fp;  /* Fixed-point safety margin from @zerolabz/lattice-core (scale: 1e6) */
    uint64_t monotonic_ns;       /* Caller-observed monotonic timestamp (advisory; chip uses own clock) */
    uint8_t  payload_sha256[32]; /* Deterministic SHA-256 digest of prompt/tool/output frame */
    uint8_t  reserved[24];       /* Zero-padded to 128 bytes */
} ZlbBreakerRequest;

/*
 * Cache-line aligned response frame (exact size: 128 bytes).
 * Carries the deterministic decision and an epoch-bound HMAC-SHA256 permit
 * minted inside process-private mlock'd memory.
 */
typedef struct
#ifdef __cplusplus
alignas(64)
#else
_Alignas(64)
#endif
ZlbBreakerResponse {
    uint32_t magic;                /* ZLB_BREAKER_ABI_MAGIC */
    uint32_t abi_version;          /* ZLB_BREAKER_ABI_VERSION */
    uint64_t seq;                  /* Echoed request seq */
    uint64_t active_epoch;         /* Current monotonic chip epoch */
    uint32_t state;                /* ZlbBreakerState */
    uint32_t trip_reason;          /* ZlbTripReason */
    uint32_t decision;             /* ZlbDecision: 0=DENY_DISCONNECTED, 1=ALLOW_WITH_PERMIT */
    uint32_t trip_count;           /* Cumulative trips in chip lifetime */
    uint64_t remaining_tokens;     /* Remaining token budget in current epoch */
    uint64_t remaining_tool_calls; /* Remaining tool-call budget in current epoch */
    uint64_t lease_expiry_ns;      /* Monotonic expiry timestamp for permit_mac */
    uint8_t  permit_mac[32];       /* HMAC-SHA256 permit (all-zero when denied/tripped) */
    uint8_t  reserved[32];         /* Zero-padded to 128 bytes */
} ZlbBreakerResponse;

#ifdef __cplusplus
} /* extern "C" */

/* Compile-time ABI Drift Guards (ZeroLabz Chip Foundry CI Standard) */
static_assert(sizeof(ZlbBreakerRequest) == 128, "ABI drift: ZlbBreakerRequest must be exactly 128 bytes");
static_assert(alignof(ZlbBreakerRequest) == 64, "ABI drift: ZlbBreakerRequest must be 64-byte aligned");
static_assert(sizeof(ZlbBreakerResponse) == 128, "ABI drift: ZlbBreakerResponse must be exactly 128 bytes");
static_assert(alignof(ZlbBreakerResponse) == 64, "ABI drift: ZlbBreakerResponse must be 64-byte aligned");

/*
 * Lock-free shared-memory IPC slot placed in /dev/shm or UDS memfd (SCM_RIGHTS).
 * Contains ZERO cryptographic secrets or policy tables—only request/response frames.
 */
struct alignas(64) ZlbShmSlot {
    std::atomic<uint32_t> doorbell;
    uint32_t abi_magic;
    uint32_t abi_version;
    uint32_t reserved_pad;
    uint64_t chip_pid;
    std::atomic<uint64_t> published_epoch;
    std::atomic<uint32_t> published_state;
    uint32_t reserved_pad2;
    uint8_t  header_pad[24];
    ZlbBreakerRequest  request;
    ZlbBreakerResponse response;
};

static_assert(sizeof(ZlbShmSlot) == 320, "ABI drift: ZlbShmSlot must be exactly 320 bytes");
static_assert(offsetof(ZlbShmSlot, request) == 64, "ABI drift: request must start on cache line 1");
static_assert(offsetof(ZlbShmSlot, response) == 192, "ABI drift: response must start on cache line 3");
#endif
