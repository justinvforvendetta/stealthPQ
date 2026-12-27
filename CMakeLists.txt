# Copyright (c) 2026 Justin Valo (https://github.com/justinvforvendetta)
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)
project(StealthPQ VERSION 1.0.0 LANGUAGES CXX)

set(STEALTHPQ_MIN_OPENSSL 3.5)
find_package(OpenSSL ${STEALTHPQ_MIN_OPENSSL} REQUIRED COMPONENTS Crypto)

add_library(stealthpq STATIC stealthpq.cpp)
add_library(StealthPQ::stealthpq ALIAS stealthpq)
target_compile_features(stealthpq PUBLIC cxx_std_17)
target_include_directories(stealthpq PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(stealthpq PRIVATE OpenSSL::Crypto)

include(CTest)
if(BUILD_TESTING)
    add_executable(stealthpq_roundtrip tests/roundtrip.cpp)
    target_link_libraries(stealthpq_roundtrip PRIVATE StealthPQ::stealthpq)
    add_test(NAME stealthpq_roundtrip COMMAND stealthpq_roundtrip)
    add_test(NAME stealthpq_locked_roundtrip COMMAND stealthpq_roundtrip --locked)
    set_tests_properties(stealthpq_locked_roundtrip PROPERTIES SKIP_RETURN_CODE 77)
endif()
