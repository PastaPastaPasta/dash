#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only NIST P-384 arithmetic and RFC 9380 hash-to-curve.

WARNING: This code is slow, uses bad randomness, does not properly protect
keys, and is trivially vulnerable to side channel attacks. Do not use for
anything but tests.

It is written from the standards (SEC 1, FIPS 186-5, RFC 9380) and shares no
code with src/p384, so the two can be checked against each other.
"""
import hashlib
import unittest

P = 2**384 - 2**128 - 2**96 + 2**32 - 1
N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
A = P - 3
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
GX = 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
GY = 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
G = (GX, GY)
INFINITY = None

SCALAR_SIZE = 48
POINT_SIZE = 49


def is_on_curve(pt):
    if pt is INFINITY:
        return True
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def point_neg(pt):
    if pt is INFINITY:
        return INFINITY
    return (pt[0], (-pt[1]) % P)


def point_add(p1, p2):
    if p1 is INFINITY:
        return p2
    if p2 is INFINITY:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return INFINITY
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def point_mul(k, pt):
    k %= N
    acc = INFINITY
    while k:
        if k & 1:
            acc = point_add(acc, pt)
        pt = point_add(pt, pt)
        k >>= 1
    return acc


def point_to_bytes(pt):
    """SEC 1 compressed encoding. The identity has none."""
    assert pt is not INFINITY
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(SCALAR_SIZE, 'big')


def point_from_bytes(data):
    """Decode a SEC 1 compressed point, or return None if it is not one."""
    if len(data) != POINT_SIZE or data[0] not in (2, 3):
        return None
    x = int.from_bytes(data[1:], 'big')
    if x >= P:
        return None
    rhs = (x * x * x + A * x + B) % P
    y = pow(rhs, (P + 1) // 4, P)
    if y * y % P != rhs:
        return None
    if (y & 1) != (data[0] & 1):
        y = P - y
    return (x, y)


def scalar_to_bytes(k):
    return (k % N).to_bytes(SCALAR_SIZE, 'big')


def expand_message_xmd_sha384(msg, dst, len_in_bytes):
    """RFC 9380 section 5.3.1 with SHA-384."""
    b_in_bytes = 48
    s_in_bytes = 128
    ell = (len_in_bytes + b_in_bytes - 1) // b_in_bytes
    assert ell <= 255 and len_in_bytes <= 65535 and len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    msg_prime = bytes(s_in_bytes) + msg + len_in_bytes.to_bytes(2, 'big') + b'\x00' + dst_prime
    b_0 = hashlib.sha384(msg_prime).digest()
    b_i = hashlib.sha384(b_0 + b'\x01' + dst_prime).digest()
    uniform = b_i
    for i in range(2, ell + 1):
        b_i = hashlib.sha384(bytes(x ^ y for x, y in zip(b_0, b_i)) + bytes([i]) + dst_prime).digest()
        uniform += b_i
    return uniform[:len_in_bytes]


def hash_to_field(msg, dst, count):
    """RFC 9380 section 5.2 for P-384: m = 1, L = 72."""
    length = 72
    uniform = expand_message_xmd_sha384(msg, dst, count * length)
    return [int.from_bytes(uniform[i * length:(i + 1) * length], 'big') % P for i in range(count)]


def map_to_curve_sswu(u):
    """RFC 9380 section 6.6.2 with Z = -12."""
    z = P - 12
    tv1 = (z * z * pow(u, 4, P) + z * u * u) % P
    tv1 = pow(tv1, -1, P) if tv1 else 0
    if tv1 == 0:
        x1 = B * pow(z * A, -1, P) % P
    else:
        x1 = (-B) * pow(A, -1, P) * (1 + tv1) % P
    gx1 = (x1 * x1 * x1 + A * x1 + B) % P
    x2 = z * u * u * x1 % P
    gx2 = (x2 * x2 * x2 + A * x2 + B) % P
    y1 = pow(gx1, (P + 1) // 4, P)
    if y1 * y1 % P == gx1:
        x, y = x1, y1
    else:
        x, y = x2, pow(gx2, (P + 1) // 4, P)
        assert y * y % P == gx2
    if (u & 1) != (y & 1):
        y = P - y
    return (x, y)


def hash_to_curve(msg, dst):
    """RFC 9380 hash_to_curve for the suite P384_XMD:SHA-384_SSWU_RO_."""
    u = hash_to_field(msg, dst, 2)
    return point_add(map_to_curve_sswu(u[0]), map_to_curve_sswu(u[1]))


class TestFrameworkP384(unittest.TestCase):
    def test_group(self):
        self.assertTrue(is_on_curve(G))
        self.assertIs(point_mul(N, G), INFINITY)
        self.assertEqual(point_mul(N - 1, G), point_neg(G))
        self.assertEqual(point_add(G, G), point_mul(2, G))
        self.assertEqual(point_from_bytes(point_to_bytes(point_mul(7, G))), point_mul(7, G))
        self.assertIsNone(point_from_bytes(bytes(POINT_SIZE)))
        self.assertIsNone(point_from_bytes(b'\x02' + P.to_bytes(48, 'big')))

    def test_hash_to_curve_rfc9380(self):
        # RFC 9380 appendix J.3.1
        dst = b'QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_'
        vectors = [
            (b'',
             0xeb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83,
             0x0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a),
            (b'abc',
             0xe02fc1a5f44a7519419dd314e29863f30df55a514da2d655775a81d413003c4d4e7fd59af0826dfaad4200ac6f60abe1,
             0x01f638d04d98677d65bef99aef1a12a70a4cbb9270ec55248c04530d8bc1f8f90f8a6a859a7c1f1ddccedf8f96d675f6),
        ]
        for msg, x, y in vectors:
            self.assertEqual(hash_to_curve(msg, dst), (x, y))


if __name__ == '__main__':
    unittest.main()
