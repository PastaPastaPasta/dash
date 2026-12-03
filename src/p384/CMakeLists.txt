# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# backend.c includes src/hacl_p384/Hacl_P384.c as a single translation unit, see
# src/hacl_p384/README.md.
add_library(dash_p384_backend STATIC EXCLUDE_FROM_ALL
  backend.c
)
target_include_directories(dash_p384_backend SYSTEM
  PRIVATE
    ${PROJECT_SOURCE_DIR}/src/hacl_p384
    ${PROJECT_SOURCE_DIR}/src/hacl_p384/karamel/include
    ${PROJECT_SOURCE_DIR}/src/hacl_p384/karamel/krmllib/dist/minimal
)
# The verified code defines more static functions than Dash uses.
target_compile_options(dash_p384_backend PRIVATE -Wno-unused-function)
target_link_libraries(dash_p384_backend PRIVATE core_interface)
set_target_properties(dash_p384_backend PROPERTIES
  EXPORT_COMPILE_COMMANDS OFF
)

add_library(dash_p384 STATIC EXCLUDE_FROM_ALL
  p384.cpp
)
target_link_libraries(dash_p384
  PUBLIC
    dash_p384_backend
  PRIVATE
    core_interface
    bitcoin_crypto
    bitcoin_util
)
