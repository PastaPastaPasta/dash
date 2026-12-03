/* Copyright (c) 2026 The Dash Core developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef BITCOIN_P384_BACKEND_H
#define BITCOIN_P384_BACKEND_H

/*
 * C interface to the verified HACL* P-384 arithmetic in src/hacl_p384.
 *
 * backend.c includes Hacl_P384.c as one translation unit and forwards to its static
 * functions. Nothing here implements arithmetic of its own except the compositions that
 * are documented at each function.
 *
 * Every function is constant-time in the values of its inputs unless it says "variable
 * time". Output buffers may alias input buffers.
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Field element modulo p, in Montgomery form. */
typedef uint64_t dash_p384_fe[6];
/** Integer in [0, n), n the group order, as six little-endian 64-bit words. */
typedef uint64_t dash_p384_sc[6];
/** Projective point (X : Y : Z) with Montgomery-form coordinates. The identity has Z = 0. */
typedef uint64_t dash_p384_pt[18];

/** Read 48 big-endian bytes. Returns 1 if the value is below p, else 0 and r is unspecified. */
int dash_p384_fe_from_bytes(dash_p384_fe r, const uint8_t b[48]);
/** Read 72 big-endian bytes and reduce modulo p. */
void dash_p384_fe_from_bytes_wide(dash_p384_fe r, const uint8_t b[72]);
void dash_p384_fe_to_bytes(uint8_t b[48], const dash_p384_fe a);
void dash_p384_fe_add(dash_p384_fe r, const dash_p384_fe a, const dash_p384_fe b);
void dash_p384_fe_sub(dash_p384_fe r, const dash_p384_fe a, const dash_p384_fe b);
void dash_p384_fe_mul(dash_p384_fe r, const dash_p384_fe a, const dash_p384_fe b);
void dash_p384_fe_sqr(dash_p384_fe r, const dash_p384_fe a);
/** r = 1/a, or 0 when a is 0. */
void dash_p384_fe_inv(dash_p384_fe r, const dash_p384_fe a);
/** r = a^((p+1)/4). Returns 1 if r*r == a, i.e. a is a square and r is a root. */
int dash_p384_fe_sqrt(dash_p384_fe r, const dash_p384_fe a);
int dash_p384_fe_is_zero(const dash_p384_fe a);
int dash_p384_fe_eq(const dash_p384_fe a, const dash_p384_fe b);
/** Parity of the canonical representative, which is sgn0 of RFC 9380 for a prime field. */
int dash_p384_fe_is_odd(const dash_p384_fe a);
/** The curve coefficient b. The coefficient a is -3. */
void dash_p384_fe_curve_b(dash_p384_fe r);

/** Read 48 big-endian bytes. Returns 1 if the value is below n, else 0 and r is unspecified. */
int dash_p384_sc_from_bytes(dash_p384_sc r, const uint8_t b[48]);
/** Read 72 big-endian bytes and reduce modulo n. */
void dash_p384_sc_from_bytes_wide(dash_p384_sc r, const uint8_t b[72]);
void dash_p384_sc_to_bytes(uint8_t b[48], const dash_p384_sc a);
void dash_p384_sc_add(dash_p384_sc r, const dash_p384_sc a, const dash_p384_sc b);
void dash_p384_sc_sub(dash_p384_sc r, const dash_p384_sc a, const dash_p384_sc b);
void dash_p384_sc_mul(dash_p384_sc r, const dash_p384_sc a, const dash_p384_sc b);
/** r = 1/a modulo n, or 0 when a is 0. */
void dash_p384_sc_inv(dash_p384_sc r, const dash_p384_sc a);
int dash_p384_sc_is_zero(const dash_p384_sc a);
int dash_p384_sc_eq(const dash_p384_sc a, const dash_p384_sc b);

void dash_p384_pt_set_identity(dash_p384_pt r);
void dash_p384_pt_set_generator(dash_p384_pt r);
/** Decode a SEC1 compressed point (0x02 or 0x03, then x). Returns 1 if it is on the curve.
 *  The identity has no such encoding. Variable time. */
int dash_p384_pt_from_compressed(dash_p384_pt r, const uint8_t b[49]);
/** Encode as a SEC1 compressed point. Returns 0 for the identity, which has no encoding. */
int dash_p384_pt_to_compressed(uint8_t b[49], const dash_p384_pt a);
/** Write affine x and y, 48 big-endian bytes each. Returns 0 for the identity. */
int dash_p384_pt_to_raw(uint8_t xy[96], const dash_p384_pt a);
/** Build a point from affine coordinates. Returns 1 if they satisfy the curve equation. */
int dash_p384_pt_from_affine(dash_p384_pt r, const dash_p384_fe x, const dash_p384_fe y);
void dash_p384_pt_add(dash_p384_pt r, const dash_p384_pt a, const dash_p384_pt b);
void dash_p384_pt_double(dash_p384_pt r, const dash_p384_pt a);
void dash_p384_pt_neg(dash_p384_pt r, const dash_p384_pt a);
/** r = k * p by a fixed-window ladder with constant-time table lookups. */
void dash_p384_pt_mul(dash_p384_pt r, const dash_p384_sc k, const dash_p384_pt p);
/** r = k * G. */
void dash_p384_pt_mul_gen(dash_p384_pt r, const dash_p384_sc k);
int dash_p384_pt_is_identity(const dash_p384_pt a);
/** Projective equality. Variable time. */
int dash_p384_pt_eq(const dash_p384_pt a, const dash_p384_pt b);

/** ECDSA over a 48-byte digest with a caller-supplied nonce. Writes r || s. Returns 1 on
 *  success, 0 if the key or nonce is out of range or r or s is zero. */
int dash_p384_ecdsa_sign(uint8_t sig[96], const uint8_t digest[48], const uint8_t seckey[48], const uint8_t nonce[48]);
/** Verify r || s over a 48-byte digest for the affine public key x || y. Variable time. */
int dash_p384_ecdsa_verify(const uint8_t digest[48], const uint8_t pubkey_xy[96], const uint8_t sig[96]);

#ifdef __cplusplus
}
#endif

#endif /* BITCOIN_P384_BACKEND_H */
