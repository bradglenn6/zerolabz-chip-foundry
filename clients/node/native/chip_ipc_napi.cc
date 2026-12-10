/* ============================================================================
 * @zerolabz/chip-client — Zero-Dependency Node-API (N-API) IPC Shim
 *
 * Bridges Node.js/TypeScript directly to ZeroLabz Chip Foundry over:
 *   - Phase 1 Pod Sidecar:   POSIX /dev/shm SPSC ring (lattice_ipc.h)
 *   - Phase 2 Node DaemonSet: UDS + sealed memfd via SCM_RIGHTS (lattice_ipc_uds.h)
 *
 * Security invariant:
 *   - Zero cryptographic keys ever enter V8 heap or this addon.
 *   - Only plaintext/ciphertext/AAD buffers cross the shared-memory arena.
 * ============================================================================ */

#include <node_api.h>

#include "chip_abi.h"
#include "lattice_ipc.h"
#include "lattice_ipc_uds.h"

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>

namespace {

enum class TransportKind {
    kShm = 1,
    kUds = 2,
};

struct NativeClientHandle {
    TransportKind                          kind{TransportKind::kShm};
    zerolabz::ipc::ChipClient              shm_client;
    zerolabz::ipc::DaemonChipClient        uds_client;
    bool                                   connected{false};

    uint8_t* arena_base() const noexcept {
        return kind == TransportKind::kShm ? shm_client.arena_base() : uds_client.arena_base();
    }
    size_t arena_size() const noexcept {
        return kind == TransportKind::kShm ? shm_client.arena_size() : uds_client.arena_size();
    }
    uint32_t client_id() const noexcept {
        return kind == TransportKind::kUds ? uds_client.client_id() : 0u;
    }
    int32_t submit_sync(chip_frame_desc_t& desc) {
        return kind == TransportKind::kShm ? shm_client.submit_sync(desc)
                                           : uds_client.submit_sync(desc);
    }
    void disconnect() {
        if (!connected) return;
        if (kind == TransportKind::kShm) {
            shm_client.disconnect();
        } else {
            uds_client.disconnect();
        }
        connected = false;
    }
};

void finalize_handle(napi_env, void* data, void*) {
    auto* h = static_cast<NativeClientHandle*>(data);
    if (h) {
        h->disconnect();
        delete h;
    }
}

bool get_string_arg(napi_env env, napi_value val, std::string& out) {
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, nullptr, 0, &len) != napi_ok) return false;
    out.resize(len);
    if (napi_get_value_string_utf8(env, val, out.data(), len + 1, &len) != napi_ok) return false;
    return true;
}

bool get_bytes_arg(napi_env env, napi_value val, const uint8_t*& ptr, size_t& len) {
    ptr = nullptr;
    len = 0;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, val, &t) != napi_ok) return false;
    if (t == napi_undefined || t == napi_null) return true;

    bool is_buf = false;
    if (napi_is_buffer(env, val, &is_buf) == napi_ok && is_buf) {
        void* data = nullptr;
        if (napi_get_buffer_info(env, val, &data, &len) != napi_ok) return false;
        ptr = static_cast<const uint8_t*>(data);
        return true;
    }
    bool is_ta = false;
    if (napi_is_typedarray(env, val, &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type ta_type;
        void* data = nullptr;
        size_t elem_len = 0;
        if (napi_get_typedarray_info(env, val, &ta_type, &elem_len, &data, nullptr, nullptr) != napi_ok) {
            return false;
        }
        if (ta_type != napi_uint8_array && ta_type != napi_uint8_clamped_array) return false;
        ptr = static_cast<const uint8_t*>(data);
        len = elem_len;
        return true;
    }
    return false;
}

napi_value connect_common(napi_env env, napi_callback_info info, TransportKind kind) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
        napi_throw_type_error(env, "ERR_INVALID_ARG", "path/name string required");
        return nullptr;
    }
    std::string target;
    if (!get_string_arg(env, argv[0], target) || target.empty()) {
        napi_throw_type_error(env, "ERR_INVALID_ARG", "non-empty string required");
        return nullptr;
    }

    auto handle = std::make_unique<NativeClientHandle>();
    handle->kind = kind;
    bool ok = (kind == TransportKind::kShm) ? handle->shm_client.connect(target)
                                            : handle->uds_client.connect_uds(target);
    if (!ok) {
        std::string msg = std::string("failed to connect to ZeroLabz chip at ") + target;
        napi_throw_error(env, "ERR_CHIP_CONNECT", msg.c_str());
        return nullptr;
    }
    handle->connected = true;

    napi_value ext = nullptr;
    if (napi_create_external(env, handle.get(), finalize_handle, nullptr, &ext) != napi_ok) {
        napi_throw_error(env, "ERR_INTERNAL", "failed to wrap native chip handle");
        return nullptr;
    }
    handle.release();
    return ext;
}

napi_value napi_connect_shm(napi_env env, napi_callback_info info) {
    return connect_common(env, info, TransportKind::kShm);
}

napi_value napi_connect_unix(napi_env env, napi_callback_info info) {
    return connect_common(env, info, TransportKind::kUds);
}

napi_value napi_close(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
        return nullptr;
    }
    void* raw = nullptr;
    if (napi_get_value_external(env, argv[0], &raw) == napi_ok && raw) {
        static_cast<NativeClientHandle*>(raw)->disconnect();
    }
    napi_value undef = nullptr;
    napi_get_undefined(env, &undef);
    return undef;
}

napi_value napi_info(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
        napi_throw_type_error(env, "ERR_INVALID_ARG", "handle required");
        return nullptr;
    }
    void* raw = nullptr;
    if (napi_get_value_external(env, argv[0], &raw) != napi_ok || !raw) {
        napi_throw_type_error(env, "ERR_INVALID_HANDLE", "invalid chip handle");
        return nullptr;
    }
    auto* h = static_cast<NativeClientHandle*>(raw);
    napi_value obj = nullptr;
    napi_create_object(env, &obj);

    napi_value v_conn = nullptr, v_arena = nullptr, v_cid = nullptr;
    napi_get_boolean(env, h->connected, &v_conn);
    napi_create_double(env, h->connected ? static_cast<double>(h->arena_size()) : 0.0, &v_arena);
    napi_create_uint32(env, h->client_id(), &v_cid);
    napi_set_named_property(env, obj, "connected", v_conn);
    napi_set_named_property(env, obj, "arenaSize", v_arena);
    napi_set_named_property(env, obj, "clientId", v_cid);
    return obj;
}

/*
 * submitFrame(handle, opcode, cipherSuite, sessionId, flags, seqNoBigInt, payload, aad, outCap)
 *   -> { status, sessionId, epochId, out: Uint8Array }
 */
napi_value napi_submit_frame(napi_env env, napi_callback_info info) {
    size_t argc = 9;
    napi_value argv[9];
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 9) {
        napi_throw_type_error(env, "ERR_INVALID_ARG", "submitFrame requires 9 arguments");
        return nullptr;
    }

    void* raw = nullptr;
    if (napi_get_value_external(env, argv[0], &raw) != napi_ok || !raw) {
        napi_throw_type_error(env, "ERR_INVALID_HANDLE", "invalid chip handle");
        return nullptr;
    }
    auto* h = static_cast<NativeClientHandle*>(raw);
    if (!h->connected) {
        napi_throw_error(env, "ERR_CHIP_CLOSED", "chip client is closed");
        return nullptr;
    }

    uint32_t opcode = 0, suite = 0, session_id = 0, flags = 0, out_cap = 0;
    uint64_t seq_no = 0;
    bool lossless = false;

    if (napi_get_value_uint32(env, argv[1], &opcode) != napi_ok ||
        napi_get_value_uint32(env, argv[2], &suite) != napi_ok ||
        napi_get_value_uint32(env, argv[3], &session_id) != napi_ok ||
        napi_get_value_uint32(env, argv[4], &flags) != napi_ok ||
        napi_get_value_bigint_uint64(env, argv[5], &seq_no, &lossless) != napi_ok ||
        napi_get_value_uint32(env, argv[8], &out_cap) != napi_ok) {
        napi_throw_type_error(env, "ERR_INVALID_ARG", "invalid numeric/bigint argument");
        return nullptr;
    }

    const uint8_t* payload_ptr = nullptr;
    size_t payload_len = 0;
    const uint8_t* aad_ptr = nullptr;
    size_t aad_len = 0;
    if (!get_bytes_arg(env, argv[6], payload_ptr, payload_len) ||
        !get_bytes_arg(env, argv[7], aad_ptr, aad_len)) {
        napi_throw_type_error(env, "ERR_INVALID_ARG", "payload/aad must be Uint8Array, Buffer, or null");
        return nullptr;
    }

    // Align arena slices to 64-byte boundaries (satisfies 32-byte AVX2 alignment too).
    auto align64 = [](size_t v) -> size_t { return (v + 63u) & ~static_cast<size_t>(63u); };
    const size_t payload_off = 0;
    const size_t aad_off     = align64(payload_off + payload_len);
    const size_t out_off     = align64(aad_off + aad_len);
    const size_t total_need  = out_off + static_cast<size_t>(out_cap);

    if (total_need > h->arena_size()) {
        napi_throw_range_error(env, "ERR_ARENA_OVERFLOW", "frame buffers exceed mapped shared-memory arena");
        return nullptr;
    }

    uint8_t* arena = h->arena_base();
    if (payload_len > 0 && payload_ptr) {
        std::memcpy(arena + payload_off, payload_ptr, payload_len);
    }
    if (aad_len > 0 && aad_ptr) {
        std::memcpy(arena + aad_off, aad_ptr, aad_len);
    }

    chip_frame_desc_t desc{};
    desc.magic          = CHIP_FRAME_MAGIC;
    desc.opcode         = static_cast<uint16_t>(opcode);
    desc.cipher_suite   = static_cast<uint16_t>(suite);
    desc.session_id     = session_id;
    desc.flags          = flags;
    desc.seq_no         = seq_no;
    desc.payload_offset = static_cast<uint32_t>(payload_off);
    desc.payload_len    = static_cast<uint32_t>(payload_len);
    desc.aad_offset     = static_cast<uint32_t>(aad_off);
    desc.aad_len        = static_cast<uint32_t>(aad_len);
    desc.out_offset     = static_cast<uint32_t>(out_off);
    desc.out_cap        = out_cap;

    const int32_t status = h->submit_sync(desc);

    napi_value result = nullptr;
    napi_create_object(env, &result);

    napi_value v_status = nullptr, v_sid = nullptr, v_epoch = nullptr, v_out = nullptr;
    napi_create_int32(env, status, &v_status);
    napi_create_uint32(env, desc.session_id, &v_sid);
    napi_create_uint32(env, desc.epoch_id, &v_epoch);

    const size_t out_len = (status == CHIP_OK && desc.out_len <= out_cap)
                               ? static_cast<size_t>(desc.out_len)
                               : 0u;
    void* ab_data = nullptr;
    napi_value ab = nullptr;
    napi_create_arraybuffer(env, out_len, &ab_data, &ab);
    if (out_len > 0 && ab_data) {
        std::memcpy(ab_data, arena + out_off, out_len);
    }
    napi_create_typedarray(env, napi_uint8_array, out_len, ab, 0, &v_out);

    napi_set_named_property(env, result, "status", v_status);
    napi_set_named_property(env, result, "sessionId", v_sid);
    napi_set_named_property(env, result, "epochId", v_epoch);
    napi_set_named_property(env, result, "out", v_out);
    return result;
}

napi_value init_module(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"connectShm",  nullptr, napi_connect_shm,  nullptr, nullptr, nullptr, napi_default, nullptr},
        {"connectUnix", nullptr, napi_connect_unix, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"close",       nullptr, napi_close,        nullptr, nullptr, nullptr, napi_default, nullptr},
        {"info",        nullptr, napi_info,         nullptr, nullptr, nullptr, napi_default, nullptr},
        {"submitFrame", nullptr, napi_submit_frame, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init_module)

} // namespace
