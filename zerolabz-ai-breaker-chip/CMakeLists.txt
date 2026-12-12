cmake_minimum_required(VERSION 3.20)
project(zerolabz_ai_breaker_chip VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ZLB_ENABLE_SANITIZERS "Enable ASan/UBSan on GCC/Clang" OFF)

add_library(zlb_breaker_chip STATIC
    src/zlb_breaker_chip.cpp
)
target_include_directories(zlb_breaker_chip PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_options(zlb_breaker_chip PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Wpedantic -Werror>
)

add_executable(zlb-breaker-daemon
    src/breaker_daemon.cpp
)
target_link_libraries(zlb-breaker-daemon PRIVATE zlb_breaker_chip)
if(UNIX)
    target_link_libraries(zlb-breaker-daemon PRIVATE pthread rt)
endif()

enable_testing()
add_executable(test_breaker_chip
    tests/test_breaker_chip.cpp
)
target_link_libraries(test_breaker_chip PRIVATE zlb_breaker_chip)
if(UNIX)
    target_link_libraries(test_breaker_chip PRIVATE pthread)
endif()

if(ZLB_ENABLE_SANITIZERS AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    foreach(tgt zlb_breaker_chip zlb-breaker-daemon test_breaker_chip)
        target_compile_options(${tgt} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${tgt} PRIVATE -fsanitize=address,undefined)
    endforeach()
endif()

add_test(NAME zerolabz_breaker_deterministic_suite COMMAND test_breaker_chip)
