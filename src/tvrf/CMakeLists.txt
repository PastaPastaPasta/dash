# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

add_library(dash_tvrf STATIC EXCLUDE_FROM_ALL
  opkey.cpp
  tvrf.cpp
)
target_link_libraries(dash_tvrf
  PUBLIC
    dash_p384
  PRIVATE
    core_interface
    bitcoin_crypto
    bitcoin_util
)
