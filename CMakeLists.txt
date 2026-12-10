cmake_minimum_required(VERSION 3.20)
project(zerolabz_chip_foundry LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Optional path to a pinned, untouched checkout of bradglenn6/lattice-wire-native
set(ZEROLABZ_WIRE_SRC_DIR "" CACHE PATH
    "Path to read-only bradglenn6/lattice-wire-native checkout (leave empty for contract stubs)")
option(ZEROLABZ_ENABLE_AF_XDP "Enable AF_XDP zero-copy UMEM path (requires libxdp)" OFF)

# 1. Stable C11/C++20 plugin ABI + IPC + wire framing headers
add_library(zerolabz_chip_abi INTERFACE)
target_include_directories(zerolabz_chip_abi INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# 2. Out-of-tree adapter wrapping @zerolabz/wire (no binding.gyp / no addon.cpp)
add_library(chip_adapter_wire_v02 STATIC
    adapters/wire_v02.cc
)
target_link_libraries(chip_adapter_wire_v02 PUBLIC zerolabz_chip_abi)
target_compile_options(chip_adapter_wire_v02 PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Werror>
    $<$<CXX_COMPILER_ID:MSVC>:/W4 /WX>
)

if(ZEROLABZ_WIRE_SRC_DIR)
    message(STATUS "Wiring upstream @zerolabz/wire core sources from: ${ZEROLABZ_WIRE_SRC_DIR}")

    # Compile vendored C/C++20 upstream primitives in their own target (no /WX on third-party C)
    file(GLOB MLKEM512_CLEAN_C  "${ZEROLABZ_WIRE_SRC_DIR}/deps/mlkem512/clean/*.c")
    file(GLOB MLKEM512_COMMON_C "${ZEROLABZ_WIRE_SRC_DIR}/deps/mlkem512/common/*.c")

    add_library(zerolabz_wire_core STATIC
        "${ZEROLABZ_WIRE_SRC_DIR}/src/mlkem512_wrapper.cpp"
        "${ZEROLABZ_WIRE_SRC_DIR}/src/aead_chacha20poly1305.cpp"
        "${ZEROLABZ_WIRE_SRC_DIR}/src/secure_alloc.c"
        "${ZEROLABZ_WIRE_SRC_DIR}/deps/monocypher/monocypher.c"
        ${MLKEM512_CLEAN_C}
        ${MLKEM512_COMMON_C}
    )
    target_include_directories(zerolabz_wire_core PUBLIC
        "${ZEROLABZ_WIRE_SRC_DIR}/include"
        "${ZEROLABZ_WIRE_SRC_DIR}/src"
        "${ZEROLABZ_WIRE_SRC_DIR}/deps/mlkem512/clean"
        "${ZEROLABZ_WIRE_SRC_DIR}/deps/mlkem512/common"
        "${ZEROLABZ_WIRE_SRC_DIR}/deps/monocypher"
    )
    if(WIN32)
        target_link_libraries(zerolabz_wire_core PUBLIC bcrypt)
    endif()

    target_compile_definitions(chip_adapter_wire_v02 PRIVATE ZEROLABZ_WIRE_NATIVE_HEADERS=1)
    target_link_libraries(chip_adapter_wire_v02 PUBLIC zerolabz_wire_core)
else()
    message(STATUS "ZEROLABZ_WIRE_SRC_DIR not set: building wire_v02 adapter with contract stubs")
endif()

function(add_chip_binary target_name src_file link_adapter)
    add_executable(${target_name} ${src_file})
    if(${link_adapter})
        target_link_libraries(${target_name} PRIVATE chip_adapter_wire_v02 zerolabz_chip_abi)
    else()
        target_link_libraries(${target_name} PRIVATE zerolabz_chip_abi)
    endif()
    target_compile_options(${target_name} PRIVATE
        $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Werror>
        $<$<CXX_COMPILER_ID:MSVC>:/W4 /WX>
    )
    if(UNIX AND NOT APPLE)
        target_link_libraries(${target_name} PRIVATE pthread rt)
    endif()
endfunction()

# Phase 1: Pod Sidecar (/dev/shm SPSC ring) + two-process benchmark
add_chip_binary(lattice-chip-shell  shell/chip_shell.cc        TRUE)
add_chip_binary(lattice-ipc-bench   bench/lattice_ipc_bench.cc FALSE)

# Phase 2: Node DaemonSet (per-pod sealed memfd + SCM_RIGHTS) + UDP/AF_XDP gateway
add_chip_binary(lattice-daemon-shell shell/daemon_shell.cc     TRUE)
add_chip_binary(lattice-udp-gateway  shell/udp_wire_gateway.cc TRUE)
if(ZEROLABZ_ENABLE_AF_XDP)
    target_compile_definitions(lattice-udp-gateway PRIVATE ZEROLABZ_ENABLE_AF_XDP=1)
    target_link_libraries(lattice-udp-gateway PRIVATE xdp bpf)
endif()

# Phase 3: Firecracker MicroVM vHSM (AF_VSOCK PID 1 init)
add_chip_binary(lattice-vhsm-shell   shell/vsock_vhsm_shell.cc TRUE)

enable_testing()
add_test(NAME phase1_sidecar_self_test COMMAND lattice-chip-shell  --self-test)
if(UNIX AND NOT APPLE)
    add_test(NAME phase2_udp_self_test  COMMAND lattice-udp-gateway --self-test)
    add_test(NAME phase3_vhsm_self_test COMMAND lattice-vhsm-shell  --self-test)
endif()
