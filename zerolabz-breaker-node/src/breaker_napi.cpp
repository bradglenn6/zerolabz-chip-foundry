// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Raw C++20 <node_api.h> Binding for Deterministic AI Circuit Breaker
// Zero runtime dependencies; no cryptographic latch keys or control tokens ever enter V8 heap.

#define NAPI_VERSION 8
#include <node_api.h>

#include "zlb_breaker_abi.h"
#include "zlb_breaker_client.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

using zerolabz::breaker::ShmBreakerClient;

void client_finalizer(napi_env /*env*/, void* data, void* /*hint*/) {
    delete static_cast<ShmBreakerClient*>(data);
}

bool get_uint64_arg(napi_env env, napi_value val, uint64_t& out) {
    napi_valuetype t{};
    if (napi_typeof(env, val, &t) != napi_ok) return false;
    if (t == napi_bigint) {
        bool lossless = false;
        return napi_get_value_bigint_uint64(env, val, &out, &lossless) == napi_ok;
    }
    if (t == napi_number) {
        int64_t v = 0;
        if (napi_get_value_int64(env, val, &v) != napi_ok || v < 0) return false;
        out = static_cast<uint64_t>(v);
        return true;
    }
    return false;
}

bool get_int64_arg(napi_env env, napi_value val, int64_t& out) {
    napi_valuetype t{};
    if (napi_typeof(env, val, &t) != napi_ok) return false;
    if (t == napi_bigint) {
        bool lossless = false;
        return napi_get_value_bigint_int64(env, val, &out, &lossless) == napi_ok;
    }
    if (t == napi_number) {
        return napi_get_value_int64(env, val, &out) == napi_ok;
    }
    return false;
}

napi_value napi_attach(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
        napi_throw_type_error(env, "ZLB_ERR_ARGS", "attach(shmName) requires 1 string argument");
        return nullptr;
    }

    size_t str_len = 0;
    if (napi_get_value_string_utf8(env, argv[0], nullptr, 0, &str_len) != napi_ok) {
        napi_throw_type_error(env, "ZLB_ERR_ARGS", "shmName must be a UTF-8 string");
        return nullptr;
    }
    std::string shm_name(str_len, '\0');
    napi_get_value_string_utf8(env, argv[0], shm_name.data(), str_len + 1, &str_len);

    auto* client = new ShmBreakerClient();
    if (!client->attach(shm_name.c_str())) {
        delete client;
        napi_throw_error(env, "ZLB_ERR_ATTACH", "Failed to attach to /dev/shm breaker slot (daemon offline or ABI mismatch)");
        return nullptr;
    }

    napi_value ext = nullptr;
    if (napi_create_external(env, client, client_finalizer, nullptr, &ext) != napi_ok) {
        delete client;
        return nullptr;
    }
    return ext;
}

napi_value napi_detach(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
        return nullptr;
    }
    void* ptr = nullptr;
    if (napi_get_value_external(env, argv[0], &ptr) == napi_ok && ptr) {
        static_cast<ShmBreakerClient*>(ptr)->detach();
    }
    napi_value undef = nullptr;
    napi_get_undefined(env, &undef);
    return undef;
}

/*
 * gate(handle, sessionId, requestedCaps, tokenDelta, toolCallDelta, barrierMarginFp, payload, timeoutUs)
 */
napi_value napi_gate(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value argv[8];
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 8) {
        napi_throw_type_error(env, "ZLB_ERR_ARGS", "gate() requires 8 arguments");
        return nullptr;
    }

    void* ptr = nullptr;
    if (napi_get_value_external(env, argv[0], &ptr) != napi_ok || !ptr) {
        napi_throw_type_error(env, "ZLB_ERR_HANDLE", "Invalid breaker client handle");
        return nullptr;
    }

    uint64_t session_id = 0;
    uint32_t requested_caps = 0;
    uint64_t token_delta = 0;
    uint64_t tool_call_delta = 0;
    int64_t  barrier_margin_fp = 0;
    uint64_t timeout_us = 2000;

    if (!get_uint64_arg(env, argv[1], session_id) ||
        napi_get_value_uint32(env, argv[2], &requested_caps) != napi_ok ||
        !get_uint64_arg(env, argv[3], token_delta) ||
        !get_uint64_arg(env, argv[4], tool_call_delta) ||
        !get_int64_arg(env, argv[5], barrier_margin_fp) ||
        !get_uint64_arg(env, argv[7], timeout_us))
    {
        napi_throw_type_error(env, "ZLB_ERR_ARGS", "Invalid numeric arguments to gate()");
        return nullptr;
    }

    std::string payload_str;
    std::string_view payload_view;
    bool is_buf = false;
    if (napi_is_buffer(env, argv[6], &is_buf) == napi_ok && is_buf) {
        void* buf_data = nullptr;
        size_t buf_len = 0;
        napi_get_buffer_info(env, argv[6], &buf_data, &buf_len);
        payload_view = std::string_view(static_cast<const char*>(buf_data), buf_len);
    } else {
        size_t slen = 0;
        if (napi_get_value_string_utf8(env, argv[6], nullptr, 0, &slen) != napi_ok) {
            napi_throw_type_error(env, "ZLB_ERR_ARGS", "payload must be a Buffer or UTF-8 string");
            return nullptr;
        }
        payload_str.resize(slen);
        napi_get_value_string_utf8(env, argv[6], payload_str.data(), slen + 1, &slen);
        payload_view = payload_str;
    }

    auto* client = static_cast<ShmBreakerClient*>(ptr);
    const auto res = client->gate(
        session_id,
        requested_caps,
        token_delta,
        tool_call_delta,
        barrier_margin_fp,
        payload_view,
        timeout_us);

    napi_value obj = nullptr;
    napi_create_object(env, &obj);

    auto set_bool = [&](const char* k, bool v) {
        napi_value nv = nullptr;
        napi_get_boolean(env, v, &nv);
        napi_set_named_property(env, obj, k, nv);
    };
    auto set_u32 = [&](const char* k, uint32_t v) {
        napi_value nv = nullptr;
        napi_create_uint32(env, v, &nv);
        napi_set_named_property(env, obj, k, nv);
    };
    auto set_u64_num = [&](const char* k, uint64_t v) {
        napi_value nv = nullptr;
        napi_create_int64(env, static_cast<int64_t>(v), &nv);
        napi_set_named_property(env, obj, k, nv);
    };

    set_bool("allowed", res.allowed);
    set_u32("state", res.raw.state);
    set_u32("tripReason", res.raw.trip_reason);
    set_u32("tripCount", res.raw.trip_count);
    set_u64_num("activeEpoch", res.raw.active_epoch);
    set_u64_num("seq", res.raw.seq);
    set_u64_num("remainingTokens", res.raw.remaining_tokens);
    set_u64_num("remainingToolCalls", res.raw.remaining_tool_calls);
    set_u64_num("leaseExpiryNs", res.raw.lease_expiry_ns);

    napi_value mac_buf = nullptr;
    void* mac_dst = nullptr;
    napi_create_buffer_copy(env, 32, res.raw.permit_mac, &mac_dst, &mac_buf);
    napi_set_named_property(env, obj, "permitMac", mac_buf);

    return obj;
}

napi_value napi_abi_info(napi_env env, napi_callback_info /*info*/) {
    napi_value obj = nullptr;
    napi_create_object(env, &obj);

    auto set_u32 = [&](const char* k, uint32_t v) {
        napi_value nv = nullptr;
        napi_create_uint32(env, v, &nv);
        napi_set_named_property(env, obj, k, nv);
    };
    set_u32("magic", ZLB_BREAKER_ABI_MAGIC);
    set_u32("version", ZLB_BREAKER_ABI_VERSION);
    set_u32("reqBytes", static_cast<uint32_t>(sizeof(ZlbBreakerRequest)));
    set_u32("respBytes", static_cast<uint32_t>(sizeof(ZlbBreakerResponse)));
    set_u32("slotBytes", static_cast<uint32_t>(sizeof(ZlbShmSlot)));
    return obj;
}

napi_value init_module(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"attach",  nullptr, napi_attach,   nullptr, nullptr, nullptr, napi_default, nullptr},
        {"detach",  nullptr, napi_detach,   nullptr, nullptr, nullptr, napi_default, nullptr},
        {"gate",    nullptr, napi_gate,     nullptr, nullptr, nullptr, napi_default, nullptr},
        {"abiInfo", nullptr, napi_abi_info, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    return exports;
}

} // namespace

NAPI_MODULE(NODE_GYP_MODULE_NAME, init_module)
