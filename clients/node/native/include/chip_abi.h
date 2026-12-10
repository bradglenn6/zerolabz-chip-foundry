#ifndef ZEROLABZ_CHIP_ABI_H
#define ZEROLABZ_CHIP_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * ZeroLabz Software Chip Plugin Contract (ABI v1.0)
 *
 * Design invariants:
 *   1. Zero-copy data plane: all payload/AAD/output buffers live in a caller-
 *      mapped shared-memory arena referenced by byte offsets, never raw pointers.
 *   2. Secret isolation: private keys, EpochKeyManager slots, and session AEAD
 *      keys MUST stay inside the chip process's private mlock'd address space.
 *   3. Cache-line discipline: chip_frame_desc_t is exactly 64 bytes so every
 *      slot in a 65,536-slot SPSC ring avoids false sharing.
 * ============================================================================ */

#define CHIP_ABI_VERSION          0x00010000u
#define CHIP_FRAME_MAGIC          0x5A4C5732u /* "ZLW2" */
#define CHIP_SPEC_WIRE02_AAD_LEN  812u

#if defined(__cplusplus)
#define CHIP_ALIGNAS(n) alignas(n)
#else
#define CHIP_ALIGNAS(n) _Alignas(n)
#endif

/* Versioned cipher-suite identifiers (extensible without breaking ABI) */
typedef enum chip_cipher_suite {
    CHIP_SUITE_UNSPECIFIED                 = 0x0000,
    CHIP_SUITE_MLKEM512_CHACHA20POLY1305   = 0x0001, /* @zerolabz/wire v0.2.2 (ACVP FIPS 203) */
    CHIP_SUITE_MLKEM768_CHACHA20POLY1305   = 0x0002, /* NIST Level 3 expansion slot */
    CHIP_SUITE_MLKEM1024_MLDSA87           = 0x0003  /* @zerolabz/neural-threat-engine parity */
} chip_cipher_suite_t;

/* Data-plane operation opcodes */
typedef enum chip_opcode {
    CHIP_OP_NOOP             = 0x0000,
    CHIP_OP_SEAL_1RTT        = 0x0001, /* In-place or out-of-place ChaCha20-Poly1305 seal */
    CHIP_OP_OPEN_1RTT        = 0x0002, /* Two-phase inspect-then-commit anti-replay open */
    CHIP_OP_ENCAPSULATE      = 0x0003, /* ML-KEM encapsulate against peer public key */
    CHIP_OP_DECAPSULATE      = 0x0004, /* ML-KEM decapsulate into chip-local session slot */
    CHIP_OP_VERIFY_BARRIER   = 0x0005, /* @zerolabz/lattice-core SIMD memory barrier check */
    CHIP_OP_PROJECT_VECTOR   = 0x0006  /* @zerolabz/lattice-core orthogonal projection */
} chip_opcode_t;

/* Standardized status codes written back into chip_frame_desc_t.status */
typedef enum chip_status {
    CHIP_OK                    =  0,
    CHIP_ERR_INVALID_ARG       = -1,
    CHIP_ERR_BAD_MAGIC         = -2,
    CHIP_ERR_UNSUPPORTED_SUITE = -3,
    CHIP_ERR_UNSUPPORTED_OP    = -4,
    CHIP_ERR_OOB_OFFSET        = -5, /* Client offset/length exceeds shared arena bounds */
    CHIP_ERR_BAD_AAD_LEN       = -6, /* Violates strict 812-byte AAD binding */
    CHIP_ERR_AUTH_FAILED       = -7, /* AEAD tag verification failed */
    CHIP_ERR_REPLAY_DETECTED   = -8, /* Rejected by two-phase anti-replay window */
    CHIP_ERR_SESSION_NOT_FOUND = -9,
    CHIP_ERR_MEMLOCK_EXCEEDED  = -10,
    CHIP_ERR_INTERNAL          = -11
} chip_status_t;

/* Frame flags */
#define CHIP_FLAG_IN_PLACE       (1u << 0) /* out_offset == payload_offset */
#define CHIP_FLAG_STRICT_AAD_812 (1u << 1) /* Enforce SPEC-LATTICE-WIRE-02 812-byte AAD */

/* 64-byte cache-line-aligned SPSC ring descriptor (zero padding holes) */
struct chip_frame_desc {
    CHIP_ALIGNAS(64) uint32_t magic; /* Must equal CHIP_FRAME_MAGIC */
    uint16_t opcode;                 /* chip_opcode_t */
    uint16_t cipher_suite;           /* chip_cipher_suite_t */
    uint32_t session_id;             /* Opaque handle into chip-local session table */
    uint32_t flags;                  /* CHIP_FLAG_* bitmask */
    uint64_t seq_no;                 /* Monotonic frame sequence number (anti-replay) */
    uint32_t payload_offset;         /* Byte offset into shared arena */
    uint32_t payload_len;            /* Input payload length in bytes */
    uint32_t aad_offset;             /* Byte offset of AAD into shared arena */
    uint32_t aad_len;                /* AAD length in bytes (812 for SPEC-LATTICE-WIRE-02) */
    uint32_t out_offset;             /* Output buffer offset in shared arena */
    uint32_t out_cap;                /* Output buffer capacity in bytes */
    uint32_t out_len;                /* Written by chip: actual output bytes produced */
    int32_t  status;                 /* Written by chip: chip_status_t */
    uint32_t epoch_id;               /* Active/target epoch identifier */
    uint32_t reserved;               /* Reserved for future flags; must be 0 */
};
typedef struct chip_frame_desc chip_frame_desc_t;

#if defined(__cplusplus)
static_assert(sizeof(chip_frame_desc_t) == 64, "chip_frame_desc_t must be exactly 64 bytes");
static_assert(alignof(chip_frame_desc_t) == 64, "chip_frame_desc_t must be 64-byte aligned");
#else
_Static_assert(sizeof(chip_frame_desc_t) == 64, "chip_frame_desc_t must be exactly 64 bytes");
_Static_assert(_Alignof(chip_frame_desc_t) == 64, "chip_frame_desc_t must be 64-byte aligned");
#endif

/* Configuration supplied by the Chip Shell during chip_init() */
typedef struct chip_config {
    uint32_t abi_version;        /* Must match CHIP_ABI_VERSION */
    uint32_t default_suite;      /* chip_cipher_suite_t */
    size_t   mlock_budget_bytes; /* Hard ceiling aligned with RLIMIT_MEMLOCK */
    uint32_t max_sessions;       /* Upper bound on concurrent OneRttSession slots */
    uint32_t enforce_strict_aad; /* Non-zero enforces 812-byte AAD on 1-RTT frames */
} chip_config_t;

/* Shared-memory arena view passed into chip_process_batch() */
typedef struct chip_arena_view {
    uint8_t* base;               /* Base pointer of per-pod /dev/shm or memfd arena */
    size_t   size;               /* Total mapped bytes; adapter validates every offset */
} chip_arena_view_t;

/* Telemetry snapshot exported by the Chip Shell on /metrics */
typedef struct chip_metrics {
    uint64_t frames_processed;
    uint64_t frames_auth_failed;
    uint64_t frames_replay_dropped;
    uint64_t frames_oob_rejected;
    uint64_t epoch_rotations;
    uint32_t active_epoch_id;
    uint32_t active_sessions;
    uint64_t locked_secret_bytes;
} chip_metrics_t;

/* Opaque handle to an initialized engine instance */
typedef struct chip_instance chip_instance_t;

/* Core 5-function plugin vtable implemented by every out-of-tree adapter */
typedef struct chip_vtable {
    uint32_t    abi_version;
    const char* name;    /* e.g. "zerolabz-wire-chip" */
    const char* version; /* SemVer of wrapped upstream repo */

    int32_t (*init)(const chip_config_t* cfg, chip_instance_t** out_inst);
    int32_t (*process_batch)(chip_instance_t*         inst,
                             const chip_arena_view_t* arena,
                             chip_frame_desc_t*       descs,
                             size_t                   count);
    int32_t (*rotate_epoch)(chip_instance_t* inst, uint32_t* out_new_epoch_id);
    int32_t (*metrics)(const chip_instance_t* inst, chip_metrics_t* out_metrics);
    void    (*shutdown)(chip_instance_t* inst);
} chip_vtable_t;

/* Single symbol exported by each adapter static/shared module */
const chip_vtable_t* zerolabz_chip_entry(void);

#ifdef __cplusplus
}
#endif

#endif /* ZEROLABZ_CHIP_ABI_H */
