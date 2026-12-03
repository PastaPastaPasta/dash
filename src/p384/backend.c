/* Copyright (c) 2026 The Dash Core developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#if defined(__SIZEOF_INT128__)
#define HACL_CAN_COMPILE_UINT128 1
#endif

/* The verified arithmetic. Its field, scalar and point functions are static, so it is
 * included here instead of being compiled on its own. */
#include "Hacl_P384.c"

#include <p384/backend.h>

#define LIMBS 6U
#define FULL_MASK 0xFFFFFFFFFFFFFFFFULL

static uint64_t* mut(const uint64_t* p) { return (uint64_t*)p; }
static uint8_t* mutb(const uint8_t* p) { return (uint8_t*)p; }

/* R^2 mod n for R = 2^384, the constant that turns HACL's Montgomery product modulo the
 * group order into a plain product. Checked by the p384_tests unit tests. */
static void make_qmont_R2(uint64_t* r)
{
    r[0] = 0x2d319b2419b409a9ULL;
    r[1] = 0xff3d81e5df1aa419ULL;
    r[2] = 0xbc3e483afcb82947ULL;
    r[3] = 0xd40d49174aab1cc5ULL;
    r[4] = 0x3fb05b7a28266895ULL;
    r[5] = 0x0c84ee012b39bf21ULL;
}

static uint64_t is_lt_order_mask(uint64_t* a)
{
    uint64_t tmp[LIMBS] = {0U};
    p384_make_order(tmp);
    uint64_t c = bn_sub(tmp, a, tmp);
    return FStar_UInt64_gte_mask(c, 0ULL) & ~FStar_UInt64_eq_mask(c, 0ULL);
}

static uint64_t is_zero_mask(uint64_t* a)
{
    uint64_t zero[LIMBS] = {0U};
    return bn_is_eq_mask(a, zero);
}

/* Split 72 big-endian bytes into the low 48 bytes and the high 24 bytes as integers. */
static void split_wide(uint64_t* lo, uint64_t* hi, const uint8_t b[72])
{
    uint8_t hi_bytes[48] = {0U};
    memcpy(hi_bytes + 24, b, 24);
    bn_from_bytes_be(hi, hi_bytes);
    bn_from_bytes_be(lo, mutb(b + 24));
}

/* -------------------------------------------------------------------------- field */

int dash_p384_fe_from_bytes(dash_p384_fe r, const uint8_t b[48])
{
    uint64_t a[LIMBS] = {0U};
    bn_from_bytes_be(a, mutb(b));
    uint64_t ok = bn_is_lt_prime_mask(a);
    to_mont(r, a);
    return ok == FULL_MASK;
}

void dash_p384_fe_from_bytes_wide(dash_p384_fe r, const uint8_t b[72])
{
    /* value = hi * 2^384 + lo. lo is below 2^384 < 2p, so one conditional subtraction
     * reduces it. In Montgomery form hi * 2^384 is to_mont(to_mont(hi)). */
    uint64_t lo[LIMBS] = {0U}, hi[LIMBS] = {0U}, p[LIMBS] = {0U}, t[LIMBS] = {0U};
    split_wide(lo, hi, b);
    p384_make_prime(p);
    uint64_t borrow = bn_sub(t, lo, p);
    bn_cmovznz(lo, borrow, t, lo);
    to_mont(lo, lo);
    to_mont(hi, hi);
    to_mont(hi, hi);
    fadd0(r, lo, hi);
}

void dash_p384_fe_to_bytes(uint8_t b[48], const dash_p384_fe a)
{
    uint64_t t[LIMBS] = {0U};
    from_mont(t, mut(a));
    bn_to_bytes_be(b, t);
}

void dash_p384_fe_add(dash_p384_fe r, const dash_p384_fe a, const dash_p384_fe b) { fadd0(r, mut(a), mut(b)); }
void dash_p384_fe_sub(dash_p384_fe r, const dash_p384_fe a, const dash_p384_fe b) { fsub0(r, mut(a), mut(b)); }
void dash_p384_fe_mul(dash_p384_fe r, const dash_p384_fe a, const dash_p384_fe b) { fmul0(r, mut(a), mut(b)); }
void dash_p384_fe_sqr(dash_p384_fe r, const dash_p384_fe a) { fsqr0(r, mut(a)); }

void dash_p384_fe_inv(dash_p384_fe r, const dash_p384_fe a)
{
    uint64_t t[LIMBS] = {0U};
    p384_finv(t, mut(a));
    memcpy(r, t, sizeof(t));
}

int dash_p384_fe_sqrt(dash_p384_fe r, const dash_p384_fe a)
{
    uint64_t root[LIMBS] = {0U}, sq[LIMBS] = {0U}, in[LIMBS];
    memcpy(in, a, sizeof(in));
    p384_fsqrt(root, in);
    fsqr0(sq, root);
    memcpy(r, root, sizeof(root));
    return bn_is_eq_mask(sq, in) == FULL_MASK;
}

int dash_p384_fe_is_zero(const dash_p384_fe a) { return is_zero_mask(mut(a)) == FULL_MASK; }
int dash_p384_fe_eq(const dash_p384_fe a, const dash_p384_fe b) { return bn_is_eq_mask(mut(a), mut(b)) == FULL_MASK; }

int dash_p384_fe_is_odd(const dash_p384_fe a)
{
    uint64_t t[LIMBS] = {0U};
    from_mont(t, mut(a));
    return (int)(t[0] & 1ULL);
}

void dash_p384_fe_curve_b(dash_p384_fe r) { p384_make_b_coeff(r); }

/* ------------------------------------------------------------------------- scalar */

int dash_p384_sc_from_bytes(dash_p384_sc r, const uint8_t b[48])
{
    bn_from_bytes_be(r, mutb(b));
    return is_lt_order_mask(r) == FULL_MASK;
}

void dash_p384_sc_from_bytes_wide(dash_p384_sc r, const uint8_t b[72])
{
    /* value = hi * 2^384 + lo. lo is below 2^384 < 2n. hi * 2^384 mod n is the Montgomery
     * product of hi and R^2. */
    uint64_t lo[LIMBS] = {0U}, hi[LIMBS] = {0U}, r2[LIMBS] = {0U};
    split_wide(lo, hi, b);
    qmod_short(lo, lo);
    make_qmont_R2(r2);
    qmul(hi, hi, r2);
    qadd(r, lo, hi);
}

void dash_p384_sc_to_bytes(uint8_t b[48], const dash_p384_sc a) { bn_to_bytes_be(b, mut(a)); }
void dash_p384_sc_add(dash_p384_sc r, const dash_p384_sc a, const dash_p384_sc b) { qadd(r, mut(a), mut(b)); }

void dash_p384_sc_sub(dash_p384_sc r, const dash_p384_sc a, const dash_p384_sc b)
{
    uint64_t n[LIMBS] = {0U};
    p384_make_order(n);
    bn_sub_mod(r, n, mut(a), mut(b));
}

void dash_p384_sc_mul(dash_p384_sc r, const dash_p384_sc a, const dash_p384_sc b)
{
    uint64_t r2[LIMBS] = {0U}, t[LIMBS] = {0U};
    make_qmont_R2(r2);
    qmul(t, mut(a), mut(b));
    qmul(r, t, r2);
}

void dash_p384_sc_inv(dash_p384_sc r, const dash_p384_sc a)
{
    /* p384_qinv maps a*R to (1/a)*R. */
    uint64_t r2[LIMBS] = {0U}, am[LIMBS] = {0U}, inv[LIMBS] = {0U};
    make_qmont_R2(r2);
    qmul(am, mut(a), r2);
    p384_qinv(inv, am);
    from_qmont(r, inv);
}

int dash_p384_sc_is_zero(const dash_p384_sc a) { return is_zero_mask(mut(a)) == FULL_MASK; }
int dash_p384_sc_eq(const dash_p384_sc a, const dash_p384_sc b) { return bn_is_eq_mask(mut(a), mut(b)) == FULL_MASK; }

/* -------------------------------------------------------------------------- point */

void dash_p384_pt_set_identity(dash_p384_pt r) { point_zero(r); }

void dash_p384_pt_set_generator(dash_p384_pt r)
{
    p384_make_g_x(r);
    p384_make_g_y(r + 6);
    p384_make_fone(r + 12);
}

static void load_raw(dash_p384_pt r, uint8_t* xy)
{
    uint64_t x[LIMBS] = {0U}, y[LIMBS] = {0U};
    bn_from_bytes_be(x, xy);
    bn_from_bytes_be(y, xy + 48);
    to_mont(r, x);
    to_mont(r + 6, y);
    p384_make_fone(r + 12);
}

int dash_p384_pt_from_compressed(dash_p384_pt r, const uint8_t b[49])
{
    uint8_t raw[96] = {0U};
    if (!Hacl_P384_compressed_to_raw(mutb(b), raw)) return 0;
    load_raw(r, raw);
    return 1;
}

int dash_p384_pt_to_raw(uint8_t xy[96], const dash_p384_pt a)
{
    uint64_t zinv[LIMBS] = {0U}, x[LIMBS] = {0U}, y[LIMBS] = {0U};
    if (dash_p384_pt_is_identity(a)) return 0;
    p384_finv(zinv, mut(a + 12));
    fmul0(x, mut(a), zinv);
    fmul0(y, mut(a + 6), zinv);
    from_mont(x, x);
    from_mont(y, y);
    bn_to_bytes_be(xy, x);
    bn_to_bytes_be(xy + 48, y);
    return 1;
}

int dash_p384_pt_to_compressed(uint8_t b[49], const dash_p384_pt a)
{
    uint8_t raw[96] = {0U};
    if (!dash_p384_pt_to_raw(raw, a)) return 0;
    Hacl_P384_raw_to_compressed(raw, b);
    return 1;
}

int dash_p384_pt_from_affine(dash_p384_pt r, const dash_p384_fe x, const dash_p384_fe y)
{
    uint8_t raw[96] = {0U};
    dash_p384_fe_to_bytes(raw, x);
    dash_p384_fe_to_bytes(raw + 48, y);
    if (!Hacl_P384_validate_public_key(raw)) return 0;
    load_raw(r, raw);
    return 1;
}

void dash_p384_pt_add(dash_p384_pt r, const dash_p384_pt a, const dash_p384_pt b)
{
    uint64_t t[18] = {0U};
    point_add(mut(a), mut(b), t);
    memcpy(r, t, sizeof(t));
}

void dash_p384_pt_double(dash_p384_pt r, const dash_p384_pt a)
{
    uint64_t t[18] = {0U};
    point_double(mut(a), t);
    memcpy(r, t, sizeof(t));
}

void dash_p384_pt_neg(dash_p384_pt r, const dash_p384_pt a)
{
    uint64_t zero[LIMBS] = {0U}, y[LIMBS];
    fsub0(y, zero, mut(a + 6));
    memmove(r, a, 6 * sizeof(uint64_t));
    memcpy(r + 6, y, sizeof(y));
    memmove(r + 12, a + 12, 6 * sizeof(uint64_t));
}

void dash_p384_pt_mul(dash_p384_pt r, const dash_p384_sc k, const dash_p384_pt p)
{
    uint64_t t[18] = {0U};
    point_mul(t, mut(k), mut(p));
    memcpy(r, t, sizeof(t));
}

void dash_p384_pt_mul_gen(dash_p384_pt r, const dash_p384_sc k)
{
    uint64_t t[18] = {0U};
    point_mul_g(t, mut(k));
    memcpy(r, t, sizeof(t));
}

int dash_p384_pt_is_identity(const dash_p384_pt a) { return is_zero_mask(mut(a + 12)) == FULL_MASK; }

int dash_p384_pt_eq(const dash_p384_pt a, const dash_p384_pt b)
{
    uint64_t l[LIMBS] = {0U}, r[LIMBS] = {0U};
    int a_inf = dash_p384_pt_is_identity(a);
    int b_inf = dash_p384_pt_is_identity(b);
    if (a_inf || b_inf) return a_inf && b_inf;
    fmul0(l, mut(a), mut(b + 12));
    fmul0(r, mut(b), mut(a + 12));
    if (bn_is_eq_mask(l, r) != FULL_MASK) return 0;
    fmul0(l, mut(a + 6), mut(b + 12));
    fmul0(r, mut(b + 6), mut(a + 12));
    return bn_is_eq_mask(l, r) == FULL_MASK;
}

/* -------------------------------------------------------------------------- ECDSA */

int dash_p384_ecdsa_sign(uint8_t sig[96], const uint8_t digest[48], const uint8_t seckey[48], const uint8_t nonce[48])
{
    return Hacl_P384_ecdsa_sign_p384_without_hash(sig, 48U, mutb(digest), mutb(seckey), mutb(nonce));
}

int dash_p384_ecdsa_verify(const uint8_t digest[48], const uint8_t pubkey_xy[96], const uint8_t sig[96])
{
    return Hacl_P384_ecdsa_verif_without_hash(48U, mutb(digest), mutb(pubkey_xy), mutb(sig), mutb(sig + 48));
}
