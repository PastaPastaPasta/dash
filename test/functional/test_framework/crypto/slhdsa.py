#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""SLH-DSA-SHA2-192s (FIPS 205) in pure Python, for tests: key generation, signing and verification
of the pure variant with a context. Slow (a signature takes seconds) and not constant time."""

import hashlib
import hmac
import unittest

N = 24
H = 63
D = 7
HP = 9
A = 14
K = 17
LG_W = 4
W = 16
M = 39
LEN1 = 2 * N
LEN2 = 3
LEN = LEN1 + LEN2

SEED_SIZE = 3 * N
PUBLIC_KEY_SIZE = 2 * N
SECRET_KEY_SIZE = 4 * N
SIGNATURE_SIZE = (1 + K * (1 + A) + H + D * LEN) * N

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class _Adrs:
    """The 22-byte compressed address of the SHA-2 instantiation: layer, tree, type, then three
    words (key pair, chain or tree height, hash or tree index)"""
    __slots__ = ("layer", "tree", "type", "keypair", "height", "index")

    def __init__(self, layer=0, tree=0):
        self.layer = layer
        self.tree = tree
        self.type = 0
        self.keypair = 0
        self.height = 0
        self.index = 0

    def copy(self):
        other = _Adrs(self.layer, self.tree)
        other.type, other.keypair, other.height, other.index = self.type, self.keypair, self.height, self.index
        return other

    def set_type(self, adrs_type):
        self.type = adrs_type
        self.keypair = self.height = self.index = 0

    def head(self):
        return (bytes([self.layer]) + self.tree.to_bytes(8, "big") + bytes([self.type]) +
                self.keypair.to_bytes(4, "big") + self.height.to_bytes(4, "big"))

    def bytes(self):
        return self.head() + self.index.to_bytes(4, "big")


class _Hashes:
    """F, PRF (SHA-256) and H, T (SHA-512) with the PK.seed block absorbed once"""

    def __init__(self, pk_seed):
        self.pk_seed = pk_seed
        self.sha256 = hashlib.sha256(pk_seed + bytes(64 - N))
        self.sha512 = hashlib.sha512(pk_seed + bytes(128 - N))

    def f(self, adrs_bytes, data):
        h = self.sha256.copy()
        h.update(adrs_bytes + data)
        return h.digest()[:N]

    def h(self, adrs, data):
        h = self.sha512.copy()
        h.update(adrs.bytes() + data)
        return h.digest()[:N]

    def chain(self, x, adrs, start, steps):
        head = adrs.head()
        for j in range(start, start + steps):
            x = self.f(head + j.to_bytes(4, "big"), x)
        return x


def _base_2b(data, b, out_len):
    bits, total, out = 0, 0, []
    i = 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | data[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


def _wots_digits(msg):
    digits = _base_2b(msg, LG_W, LEN1)
    csum = sum(W - 1 - x for x in digits) << ((8 - ((LEN2 * LG_W) % 8)) % 8)
    return digits + _base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, "big"), LG_W, LEN2)


def _wots_sk(hs, sk_seed, adrs, i):
    sk_adrs = adrs.copy()
    sk_adrs.set_type(WOTS_PRF)
    sk_adrs.keypair = adrs.keypair
    sk_adrs.height = i
    return hs.f(sk_adrs.bytes(), sk_seed)


def _wots_pk(hs, adrs, chains):
    pk_adrs = adrs.copy()
    pk_adrs.set_type(WOTS_PK)
    pk_adrs.keypair = adrs.keypair
    return hs.h(pk_adrs, b"".join(chains))


def _wots_pkgen(hs, sk_seed, adrs):
    chains = []
    for i in range(LEN):
        adrs.height = i
        chains.append(hs.chain(_wots_sk(hs, sk_seed, adrs, i), adrs, 0, W - 1))
    return _wots_pk(hs, adrs, chains)


def _wots_sign(hs, msg, sk_seed, adrs):
    sig = []
    for i, digit in enumerate(_wots_digits(msg)):
        adrs.height = i
        sig.append(hs.chain(_wots_sk(hs, sk_seed, adrs, i), adrs, 0, digit))
    return b"".join(sig)


def _wots_pk_from_sig(hs, sig, msg, adrs):
    chains = []
    for i, digit in enumerate(_wots_digits(msg)):
        adrs.height = i
        chains.append(hs.chain(sig[i * N:(i + 1) * N], adrs, digit, W - 1 - digit))
    return _wots_pk(hs, adrs, chains)


def _xmss_tree(hs, sk_seed, adrs):
    """Every node of the XMSS tree of `adrs`, level by level from the leaves"""
    leaves = []
    for i in range(1 << HP):
        adrs.set_type(WOTS_HASH)
        adrs.keypair = i
        leaves.append(_wots_pkgen(hs, sk_seed, adrs))
    levels = [leaves]
    adrs.set_type(TREE)
    for z in range(1, HP + 1):
        below = levels[-1]
        level = []
        for i in range(len(below) // 2):
            adrs.height, adrs.index = z, i
            level.append(hs.h(adrs, below[2 * i] + below[2 * i + 1]))
        levels.append(level)
    return levels


def _auth_path(levels, idx, height):
    return b"".join(levels[j][(idx >> j) ^ 1] for j in range(height))


def _climb(hs, node, idx, auth, adrs, height, offset=0):
    """The root above `node` at leaf `idx` along `auth`; the tree index of a FORS tree is offset"""
    index = offset + idx
    for j in range(height):
        adrs.height = j + 1
        sibling = auth[j * N:(j + 1) * N]
        if (idx >> j) & 1 == 0:
            index //= 2
            adrs.index = index
            node = hs.h(adrs, node + sibling)
        else:
            index = (index - 1) // 2
            adrs.index = index
            node = hs.h(adrs, sibling + node)
    return node


def _xmss_pk_from_sig(hs, idx, sig, msg, adrs):
    adrs.set_type(WOTS_HASH)
    adrs.keypair = idx
    node = _wots_pk_from_sig(hs, sig[:LEN * N], msg, adrs)
    adrs.set_type(TREE)
    return _climb(hs, node, idx, sig[LEN * N:], adrs, HP)


def _ht_sign(hs, msg, sk_seed, idx_tree, idx_leaf):
    sig = b""
    root = msg
    for j in range(D):
        adrs = _Adrs(j, idx_tree)
        levels = _xmss_tree(hs, sk_seed, adrs)
        adrs.set_type(WOTS_HASH)
        adrs.keypair = idx_leaf
        layer_sig = _wots_sign(hs, root, sk_seed, adrs) + _auth_path(levels, idx_leaf, HP)
        sig += layer_sig
        root = levels[HP][0]
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
    return sig


def _ht_verify(hs, msg, sig, idx_tree, idx_leaf, pk_root):
    node = msg
    layer_size = (LEN + HP) * N
    for j in range(D):
        node = _xmss_pk_from_sig(hs, idx_leaf, sig[j * layer_size:(j + 1) * layer_size], node, _Adrs(j, idx_tree))
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
    return node == pk_root


def _fors_sk(hs, sk_seed, adrs, index):
    sk_adrs = adrs.copy()
    sk_adrs.set_type(FORS_PRF)
    sk_adrs.keypair = adrs.keypair
    sk_adrs.index = index
    return hs.f(sk_adrs.bytes(), sk_seed)


def _fors_roots_pk(hs, adrs, roots):
    pk_adrs = adrs.copy()
    pk_adrs.set_type(FORS_ROOTS)
    pk_adrs.keypair = adrs.keypair
    return hs.h(pk_adrs, b"".join(roots))


def _fors_sign(hs, md, sk_seed, adrs):
    sig = b""
    for i, idx in enumerate(_base_2b(md, A, K)):
        base = i << A
        adrs.height = 0
        leaves = []
        for leaf in range(1 << A):
            adrs.height, adrs.index = 0, base + leaf
            leaves.append(hs.f(adrs.bytes(), _fors_sk(hs, sk_seed, adrs, base + leaf)))
        levels = [leaves]
        for z in range(1, A + 1):
            below = levels[-1]
            level = []
            for j in range(len(below) // 2):
                adrs.height, adrs.index = z, (base >> z) + j
                level.append(hs.h(adrs, below[2 * j] + below[2 * j + 1]))
            levels.append(level)
        sig += _fors_sk(hs, sk_seed, adrs, base + idx) + _auth_path(levels, idx, A)
    return sig


def _fors_pk_from_sig(hs, sig, md, adrs):
    roots = []
    for i, idx in enumerate(_base_2b(md, A, K)):
        part = sig[i * (A + 1) * N:(i + 1) * (A + 1) * N]
        adrs.height, adrs.index = 0, (i << A) + idx
        node = hs.f(adrs.bytes(), part[:N])
        roots.append(_climb(hs, node, idx, part[N:], adrs, A, offset=i << A))
    return _fors_roots_pk(hs, adrs, roots)


def _h_msg(r, pk_seed, pk_root, msg):
    inner = hashlib.sha512(r + pk_seed + pk_root + msg).digest()
    seed = r + pk_seed + inner
    out = b""
    counter = 0
    while len(out) < M:
        out += hashlib.sha512(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:M]


def _split_digest(digest):
    md = digest[:(K * A + 7) // 8]
    tree_bytes = (H - HP + 7) // 8
    leaf_bytes = (HP + 7) // 8
    rest = digest[len(md):]
    idx_tree = int.from_bytes(rest[:tree_bytes], "big") % (1 << (H - HP))
    idx_leaf = int.from_bytes(rest[tree_bytes:tree_bytes + leaf_bytes], "big") % (1 << HP)
    return md, idx_tree, idx_leaf


def _message_prime(message, context):
    assert len(context) <= 255
    return bytes([0, len(context)]) + context + message


def keygen(seed):
    """slh_keygen_internal from SK.seed || SK.prf || PK.seed; returns (public key, secret key)"""
    assert len(seed) == SEED_SIZE
    sk_seed, sk_prf, pk_seed = seed[:N], seed[N:2 * N], seed[2 * N:]
    hs = _Hashes(pk_seed)
    pk_root = _xmss_tree(hs, sk_seed, _Adrs(D - 1, 0))[HP][0]
    return pk_seed + pk_root, sk_seed + sk_prf + pk_seed + pk_root


def sign(secret_key, message, context=b"", randomness=None):
    """slh_sign; `randomness` (N bytes) defaults to PK.seed, the deterministic variant"""
    assert len(secret_key) == SECRET_KEY_SIZE
    sk_seed, sk_prf, pk_seed, pk_root = (secret_key[i * N:(i + 1) * N] for i in range(4))
    msg = _message_prime(message, context)
    opt_rand = pk_seed if randomness is None else randomness
    r = hmac.new(sk_prf, opt_rand + msg, hashlib.sha512).digest()[:N]
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    hs = _Hashes(pk_seed)
    adrs = _Adrs(0, idx_tree)
    adrs.set_type(FORS_TREE)
    adrs.keypair = idx_leaf
    sig_fors = _fors_sign(hs, md, sk_seed, adrs)
    pk_fors = _fors_pk_from_sig(hs, sig_fors, md, adrs)
    return r + sig_fors + _ht_sign(hs, pk_fors, sk_seed, idx_tree, idx_leaf)


def verify(public_key, message, signature, context=b""):
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE or len(context) > 255:
        return False
    pk_seed, pk_root = public_key[:N], public_key[N:]
    msg = _message_prime(message, context)
    r = signature[:N]
    fors_size = K * (A + 1) * N
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    hs = _Hashes(pk_seed)
    adrs = _Adrs(0, idx_tree)
    adrs.set_type(FORS_TREE)
    adrs.keypair = idx_leaf
    pk_fors = _fors_pk_from_sig(hs, signature[N:N + fors_size], md, adrs)
    return _ht_verify(hs, pk_fors, signature[N + fors_size:], idx_tree, idx_leaf, pk_root)


class TestFrameworkSlhDsa(unittest.TestCase):
    def test_acvp(self):
        """Cases of the NIST ACVP vectors for FIPS 205, SLH-DSA-SHA2-192s: keyGen tcId 41, and the
        deterministic pure sigGen tcId 180 through the external interface"""
        seed = bytes.fromhex("d08bb6f89d7de5cd278a63db307e7b1e03b451581f4c96d2"
                             "fc2a0a9952b69f67b0d6f36f9ffb7b187b5950b1a717c96c"
                             "dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50")
        pk, sk = keygen(seed)
        self.assertEqual(pk.hex(), "dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50"
                                   "895b8a319ca3fa026cd4d8a1f17f91746c32f85522bcba51")
        self.assertEqual(sk, seed + pk[N:])

        sk = bytes.fromhex("6195855eb6bb672ebae08eebde4c7600e97d6ea4e2358c95"
                           "5de20d085c011a369f76cf761ef0491b9667e9651751a28f"
                           "5f44c29ea1c2b60f1684661d0152d3f60f84ef6a2972b3d0"
                           "8b549f3c24f8e495c9795349c80e5c1848d82c53e7cdf6e3")
        context = bytes.fromhex(
            "00932d081fa5a5ccfb8435c0413cb1d33a25849d0ca628c03fb036dad323c49a0668db8582061622bfa6173061a2adc1"
            "7575f95140970ddc19af0f36c8657312b59763effd27493477c5341a8241704fe7fe3f46367a326957d8adcb3b8ee8f3"
            "c19972d1f195bfb5bc2fcc720065b4c67b4ac4b05934ac27695484bddd05644338357f3708eb99acaf987be2a29bbddb"
            "968ad19fd1202940d07abd8b416f4e38126e0ebe414b514cea96d082757ca227e0c52c2c3e77b246f4c082593884437f1b")
        signature = sign(sk, b"\xf0", context)
        self.assertEqual(len(signature), SIGNATURE_SIZE)
        self.assertEqual(hashlib.sha256(signature).hexdigest(), "1aeae92245ef8eff34063dfcfee8641cbfceac61aa272272c78f483b576c42fa")
        self.assertTrue(verify(sk[2 * N:], b"\xf0", signature, context))
        self.assertFalse(verify(sk[2 * N:], b"\xf1", signature, context))
        self.assertFalse(verify(sk[2 * N:], b"\xf0", signature, context[1:]))
        self.assertFalse(verify(sk[2 * N:], b"\xf0", signature[:-1] + bytes([signature[-1] ^ 1]), context))
