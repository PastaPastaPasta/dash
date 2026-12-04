#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only implementation of the P-384 threshold VRF used by P-384 quorums.

WARNING: This code is slow, uses bad randomness, does not properly protect
keys, and is trivially vulnerable to side channel attacks. Do not use for
anything but tests.

Written from the DIP text, independently of src/tvrf. Members are numbered
from 0 and member i holds the share f(i + 1).
"""
import hashlib
import json
import os
import unittest

from . import p384
from .crypto.bip324_cipher import aead_chacha20_poly1305_decrypt, aead_chacha20_poly1305_encrypt

DST_HASH_TO_CURVE = b'DASH-TVRF-V01-CS01-with-P384_XMD:SHA-384_SSWU_RO_'
TAG_CHALLENGE = b'DASH-TVRF-V01-challenge'
TAG_SHARE_KEY = b'DASH-TVRF-V01-share-key'
CHALLENGE_SIZE = 16
PARTIAL_EVAL_SIZE = p384.POINT_SIZE + CHALLENGE_SIZE + p384.SCALAR_SIZE
MAX_MEMBERS = 400


def hash_to_group(msg):
    assert len(msg) == 32
    return p384.hash_to_curve(msg, DST_HASH_TO_CURVE)


def challenge(h, pk_share, sigma, r1, r2):
    data = bytes([len(TAG_CHALLENGE)]) + TAG_CHALLENGE
    for pt in (p384.G, h, pk_share, sigma, r1, r2):
        data += p384.point_to_bytes(pt)
    return hashlib.sha384(data).digest()[:CHALLENGE_SIZE]


def evaluate(sk_share, msg, nonce):
    """A serialised partial evaluation: sigma || c || z."""
    h = hash_to_group(msg)
    sigma = p384.point_mul(sk_share, h)
    c = challenge(h, p384.point_mul(sk_share, p384.G), sigma, p384.point_mul(nonce, p384.G), p384.point_mul(nonce, h))
    z = (nonce + int.from_bytes(c, 'big') * sk_share) % p384.N
    return p384.point_to_bytes(sigma) + c + p384.scalar_to_bytes(z)


def parse_partial(data):
    """Return (sigma, c, z) or None if the bytes are not a partial evaluation."""
    if len(data) != PARTIAL_EVAL_SIZE:
        return None
    sigma = p384.point_from_bytes(data[:p384.POINT_SIZE])
    c = data[p384.POINT_SIZE:p384.POINT_SIZE + CHALLENGE_SIZE]
    z = int.from_bytes(data[p384.POINT_SIZE + CHALLENGE_SIZE:], 'big')
    if sigma is None or z >= p384.N:
        return None
    return sigma, c, z


def verify_partial(pk_share, msg, data):
    parsed = parse_partial(data)
    if parsed is None:
        return False
    sigma, c, z = parsed
    if pk_share is p384.INFINITY:
        # no member has the identity as its public share: it has no encoding
        return False
    h = hash_to_group(msg)
    c_int = int.from_bytes(c, 'big')
    r1 = p384.point_add(p384.point_mul(z, p384.G), p384.point_neg(p384.point_mul(c_int, pk_share)))
    r2 = p384.point_add(p384.point_mul(z, h), p384.point_neg(p384.point_mul(c_int, sigma)))
    if r1 is p384.INFINITY or r2 is p384.INFINITY:
        return False
    return challenge(h, pk_share, sigma, r1, r2) == c


def deal(coefficients, members):
    """Verification vector and shares of the polynomial with the given coefficients."""
    vvec = [p384.point_mul(a, p384.G) for a in coefficients]
    shares = [sum(a * pow(i + 1, k, p384.N) for k, a in enumerate(coefficients)) % p384.N for i in range(members)]
    return vvec, shares


def eval_verification_vector(vvec, index):
    acc = p384.INFINITY
    for k, pt in enumerate(vvec):
        acc = p384.point_add(acc, p384.point_mul(pow(index + 1, k, p384.N), pt))
    return acc


def lagrange_at_zero(indexes):
    coefficients = []
    for i in indexes:
        num, den = 1, 1
        for j in indexes:
            if j != i:
                num = num * (j + 1) % p384.N
                den = den * (j - i) % p384.N
        coefficients.append(num * pow(den, -1, p384.N) % p384.N)
    return coefficients


def ser_compact_size(n):
    if n < 253:
        return bytes([n])
    assert n < 0x10000
    return b'\xfd' + n.to_bytes(2, 'little')


def ser_certificate(members, evals):
    """Serialise a certificate from {member index: partial evaluation bytes}."""
    bits = bytearray((members + 7) // 8)
    for i in evals:
        bits[i // 8] |= 1 << (i % 8)
    return ser_compact_size(members) + bytes(bits) + b''.join(evals[i] for i in sorted(evals))


def parse_certificate(data):
    """Return (members, {member index: partial evaluation bytes}) or None."""
    if not data:
        return None
    if data[0] < 253:
        members, pos = data[0], 1
    elif data[0] == 253 and len(data) >= 3:
        members, pos = int.from_bytes(data[1:3], 'little'), 3
        if members < 253:
            return None
    else:
        return None
    if members > MAX_MEMBERS:
        return None
    nbytes = (members + 7) // 8
    bits = data[pos:pos + nbytes]
    if len(bits) != nbytes:
        return None
    pos += nbytes
    indexes = [i for i in range(nbytes * 8) if bits[i // 8] & (1 << (i % 8))]
    if any(i >= members for i in indexes):
        return None
    if len(data) != pos + len(indexes) * PARTIAL_EVAL_SIZE:
        return None
    return members, {i: data[pos + n * PARTIAL_EVAL_SIZE:pos + (n + 1) * PARTIAL_EVAL_SIZE] for n, i in enumerate(indexes)}


def verify_certificate(vvec, members, msg, data):
    parsed = parse_certificate(data)
    if parsed is None or parsed[0] != members or len(parsed[1]) != len(vvec):
        return False
    return all(verify_partial(eval_verification_vector(vvec, i), msg, e) for i, e in parsed[1].items())


def combine(data):
    """The VRF value of a verified certificate, as a compressed point."""
    _, evals = parse_certificate(data)
    indexes = sorted(evals)
    acc = p384.INFINITY
    for lam, i in zip(lagrange_at_zero(indexes), indexes):
        acc = p384.point_add(acc, p384.point_mul(lam, parse_partial(evals[i])[0]))
    return p384.point_to_bytes(acc)


def ecdsa_verify(pubkey, msg_hash, sig):
    """ECDSA P-384 with SHA-384 over the 32-byte hash, r || s, low s only."""
    if len(sig) != 96:
        return False
    r = int.from_bytes(sig[:48], 'big')
    s = int.from_bytes(sig[48:], 'big')
    if not (0 < r < p384.N and 0 < s <= (p384.N - 1) // 2):
        return False
    e = int.from_bytes(hashlib.sha384(msg_hash).digest(), 'big')
    w = pow(s, -1, p384.N)
    pt = p384.point_add(p384.point_mul(e * w, p384.G), p384.point_mul(r * w, pubkey))
    return pt is not p384.INFINITY and pt[0] % p384.N == r


def ecdsa_sign(seckey, msg_hash, nonce):
    e = int.from_bytes(hashlib.sha384(msg_hash).digest(), 'big')
    r = p384.point_mul(nonce, p384.G)[0] % p384.N
    s = pow(nonce, -1, p384.N) * (e + r * seckey) % p384.N
    assert r != 0 and s != 0
    if s > (p384.N - 1) // 2:
        s = p384.N - s
    return r.to_bytes(48, 'big') + s.to_bytes(48, 'big')


def share_key(context, ephemeral, recipient, index, shared):
    """The ChaCha20-Poly1305 key that protects the DKG share for one recipient."""
    data = bytes([len(TAG_SHARE_KEY)]) + TAG_SHARE_KEY + context
    data += p384.point_to_bytes(ephemeral) + p384.point_to_bytes(recipient) + index.to_bytes(4, 'little')
    data += shared[0].to_bytes(p384.SCALAR_SIZE, 'big')
    return hashlib.sha384(data).digest()[:32]


def encrypt_share(context, ephemeral_key, recipient, index, share):
    """The 64-byte ciphertext of one DKG share."""
    ephemeral = p384.point_mul(ephemeral_key, p384.G)
    key = share_key(context, ephemeral, recipient, index, p384.point_mul(ephemeral_key, recipient))
    return aead_chacha20_poly1305_encrypt(key, bytes(12), b'', p384.scalar_to_bytes(share))


def decrypt_share(context, ephemeral, seckey, index, blob):
    """The share, or None if the ciphertext does not authenticate or does not hold a scalar below the group order."""
    recipient = p384.point_mul(seckey, p384.G)
    key = share_key(context, ephemeral, recipient, index, p384.point_mul(seckey, ephemeral))
    plain = aead_chacha20_poly1305_decrypt(key, bytes(12), b'', blob)
    if plain is None or len(plain) != p384.SCALAR_SIZE or int.from_bytes(plain, 'big') >= p384.N:
        return None
    return int.from_bytes(plain, 'big')


class TestFrameworkTvrf(unittest.TestCase):
    def test_certificate_verdicts(self):
        """The certificates of src/test/data/p384_certificate_verdicts.json get the verdict here
        that the node gives them (the unit test certificate_verdicts_agree_with_python reads the
        same file): the member rule of a quorum and the verification of the certificate, stated
        twice, in two languages, over two implementations of the curve."""
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "..", "src", "test", "data", "p384_certificate_verdicts.json")
        with open(path, encoding='utf8') as f:
            cases = json.load(f)
        self.assertEqual(len(cases), 15)
        vectors = {}
        for case in cases:
            if case['vvec'] not in vectors:
                encoded = bytes.fromhex(case['vvec'])
                vectors[case['vvec']] = [p384.point_from_bytes(encoded[at:at + p384.POINT_SIZE]) for at in range(0, len(encoded), p384.POINT_SIZE)]
            certificate = bytes.fromhex(case['certificate'])
            parsed = parse_certificate(certificate)
            valid = parsed is not None and all(
                index < case['members'] and case['valid_members'][index] == '1' for index in parsed[1]) and bool(
                verify_certificate(vectors[case['vvec']], case['size'], bytes.fromhex(case['msg']), certificate))
            self.assertEqual(valid, case['valid'], case['name'])

    def test_threshold_evaluation(self):
        coefficients = [int.from_bytes(hashlib.sha512(b'coefficient %d' % k).digest(), 'big') % p384.N for k in range(3)]
        members = 5
        vvec, shares = deal(coefficients, members)
        msg = hashlib.sha256(b'message').digest()
        evals = {i: evaluate(shares[i], msg, 1000 + i) for i in range(members)}
        for i in range(members):
            self.assertEqual(p384.point_mul(shares[i], p384.G), eval_verification_vector(vvec, i))
            self.assertTrue(verify_partial(eval_verification_vector(vvec, i), msg, evals[i]))
            self.assertFalse(verify_partial(eval_verification_vector(vvec, (i + 1) % members), msg, evals[i]))
        expected = p384.point_to_bytes(p384.point_mul(coefficients[0], hash_to_group(msg)))
        for subset in ([0, 1, 2], [2, 3, 4], [0, 2, 4]):
            cert = ser_certificate(members, {i: evals[i] for i in subset})
            self.assertTrue(verify_certificate(vvec, members, msg, cert))
            self.assertEqual(combine(cert), expected)
        self.assertFalse(verify_certificate(vvec, members, msg, ser_certificate(members, {i: evals[i] for i in [0, 1]})))
        self.assertFalse(verify_certificate(vvec, members, hashlib.sha256(b'other').digest(), cert))

    def test_share_encryption(self):
        seckey = 0xabcdef
        recipient = p384.point_mul(seckey, p384.G)
        context = hashlib.sha256(b'context').digest()
        blob = encrypt_share(context, 0x1234, recipient, 7, 0x5555)
        self.assertEqual(len(blob), 64)
        ephemeral = p384.point_mul(0x1234, p384.G)
        self.assertEqual(decrypt_share(context, ephemeral, seckey, 7, blob), 0x5555)
        self.assertIsNone(decrypt_share(context, ephemeral, seckey, 8, blob))
        self.assertIsNone(decrypt_share(context, ephemeral, seckey + 1, 7, blob))

    def test_ecdsa(self):
        seckey = 0x1234567890abcdef
        pubkey = p384.point_mul(seckey, p384.G)
        msg_hash = hashlib.sha256(b'message').digest()
        sig = ecdsa_sign(seckey, msg_hash, 0xfedcba9876543210)
        self.assertTrue(ecdsa_verify(pubkey, msg_hash, sig))
        high_s = sig[:48] + (p384.N - int.from_bytes(sig[48:], 'big')).to_bytes(48, 'big')
        self.assertFalse(ecdsa_verify(pubkey, msg_hash, high_s))
        self.assertFalse(ecdsa_verify(pubkey, hashlib.sha256(b'other').digest(), sig))


if __name__ == '__main__':
    unittest.main()
