# HACL\* P-384 (as distributed in NSS)

Formally verified NIST P-384 arithmetic generated from the HACL\* project. This is the
P-384 implementation Mozilla ships in NSS and Firefox.

| | |
|---|---|
| Upstream | https://github.com/nss-dev/nss (mirror of https://hg.mozilla.org/projects/nss) |
| Commit | `8d3f542d585405b9619a22715e78311af4a84a45` (2026-12-02) |
| Path upstream | `lib/freebl/verified/` |
| Origin of the code | HACL\*, https://github.com/hacl-star/hacl-star, extracted to C with KaRaMeL, https://github.com/FStarLang/karamel |
| Licence | MIT (the `Hacl_*` files, see their headers); Apache-2.0 and MIT (the KaRaMeL support headers under `karamel/`) |

The files are byte-for-byte copies of the upstream files. Do not edit them. Only the files
`Hacl_P384.c` needs were taken:

```
Hacl_P384.c  Hacl_P384.h  Hacl_Krmllib.h  lib_intrinsics.h
Hacl_IntTypes_Intrinsics.h  Hacl_IntTypes_Intrinsics_128.h
internal/Hacl_Krmllib.h  internal/Hacl_Bignum_Base.h
karamel/include/krmllib.h  karamel/include/krml/**
karamel/krmllib/dist/minimal/*.h
```

`lib_intrinsics.h`, `karamel/include/krmllib.h` and `karamel/include/krml/fstar_int.h` carry no
licence header of their own upstream; they are part of the HACL\* and KaRaMeL distributions
named above. Upstream's `config.h` is an empty file and was not copied; `lib_intrinsics.h`
includes it only if it exists.

## What it provides

Constant-time field arithmetic modulo the P-384 prime and modulo the group order, complete
projective point addition and doubling, constant-time fixed-window scalar multiplication,
point validation and compressed-point decoding, plus ECDSA and ECDH on top.

## How Dash uses it

`Hacl_P384.c` is not compiled on its own. `src/p384/backend.c` includes it as a single
translation unit so that the verified `static` field, scalar and point functions can be
reused for the threshold VRF in `src/tvrf/`, which the public ECDSA/ECDH interface does not
expose. See `src/p384/README.md`.

## Updating

Copy the same files from a newer NSS commit, update the commit above, and run
`test_dash --run_test=p384_tests,tvrf_tests`.
