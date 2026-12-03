# P-384 for the threshold VRF

| File | What it is |
|---|---|
| `backend.h`, `backend.c` | A C interface to the verified HACL\* arithmetic in `src/hacl_p384`. `backend.c` includes `Hacl_P384.c` as one translation unit and forwards to its `static` functions. The only arithmetic composed here is plain (non-Montgomery) multiplication and inversion modulo the group order, wide reduction, projective point equality and negation |
| `p384.h`, `p384.cpp` | `Scalar` and `Point` value types with Dash serialisation (48-byte big-endian scalars, 49-byte SEC1 compressed points, the identity never accepted), variable-time multi-scalar multiplication and fixed-base tables for public data, and RFC 9380 hash-to-curve for the suite `P384_XMD:SHA-384_SSWU_RO_` |

Secret scalars only ever reach `Point::Mul`, `Point::MulGen` and the `Scalar` operators, which are
constant-time in HACL\*. Everything named `Vartime`, `BatchInvert`, point decoding and hash-to-curve
is for public inputs.

Tests: `test_dash --run_test=p384_tests` (RFC 9380 appendix J.2.1, RFC 6979 appendix A.2.6,
Project Wycheproof ECDSA P-384/SHA-384, and values from the independent Python implementation in
`test/functional/test_framework/p384.py`).
