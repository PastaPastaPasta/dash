Description
------------

This directory contains data-driven tests for various aspects of Dash.

License
--------

The data files in this directory are distributed under the MIT software
license, see the accompanying file COPYING or
https://www.opensource.org/licenses/mit-license.php.

`wycheproof_ecdsa_secp384r1_sha384_p1363.json` is derived from Project Wycheproof
(https://github.com/C2SP/wycheproof, commit `c0cfeee0654850a5f407628a00381e6e685227cd`,
`testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json`), which is distributed under the
Apache License 2.0. Each test was reduced to
`[tcId, public key x || y, message, signature r || s, valid]`.
