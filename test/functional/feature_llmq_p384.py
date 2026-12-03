#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Quorums that sign with the P-384 threshold VRF (deployment p384tvrf).

Before the deployment activates nothing changes. After it, masternodes register
P-384 operator keys, P-384 quorums form next to the BLS ones, and what they
produce verifies with the independent Python implementation of the scheme.
"""

from test_framework.messages import hash256, ser_compact_size, ser_uint256
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, softfork_active
from test_framework import p384, tvrf

ACTIVATION_HEIGHT = 300
DKG_DELAY = 20
SIGNING_DELAY = 68
LLMQ_P384_CHAINLOCKS = 120


def bits_from_hex(hex_bits, size):
    data = bytes.fromhex(hex_bits)
    return [bool(data[i // 8] & (1 << (i % 8))) for i in range(size)]


def ser_bits(bits):
    data = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        if bit:
            data[i // 8] |= 1 << (i % 8)
    return ser_compact_size(len(bits)) + bytes(data)


def p384_commitment_hash(llmq_type, quorum_hash, valid_members, vvec_hex):
    vvec = b''.join(bytes.fromhex(point) for point in vvec_hex)
    vvec_hash = hash256(ser_compact_size(len(vvec_hex)) + vvec)
    data = bytes([llmq_type]) + ser_uint256(int(quorum_hash, 16)) + ser_bits(valid_members)
    data += bytes.fromhex(vvec_hex[0]) + vvec_hash
    return hash256(data)


class LLMQP384Test(DashTestFramework):
    def set_test_params(self):
        self.set_dash_test_params(6, 5)
        self.set_dash_llmq_test_params(5, 3)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:-1")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()

        self.test_before_activation()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.test_key_registration()
        quorum_hash = self.test_quorum_formation()
        self.test_signing(quorum_hash)

    def test_before_activation(self):
        node = self.nodes[0]
        self.log.info("Before activation: BLS quorums and ChainLocks as always, nothing of P-384 accepted")
        assert not softfork_active(node, 'p384tvrf')
        assert 'llmq_p384_chainlocks' not in node.quorum('list')
        mn = self.mninfo[0]
        fee_address = node.getnewaddress()
        node.sendtoaddress(fee_address, 0.01)
        assert_raises_rpc_error(-1, "bad-protx-p384-inactive", node.protx, 'update_p384_key', mn.proTxHash,
                                mn.keyOperatorP384, mn.keyOperator, fee_address)
        self.mine_quorum()
        assert 'llmq_p384_chainlocks' not in node.quorum('list')
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        assert 'pubKeyOperatorP384' not in node.protx('info', mn.proTxHash)['state']

    def test_key_registration(self):
        node = self.nodes[0]
        self.log.info("Masternodes register their P-384 operator keys")
        mn = self.mninfo[0]
        fee_address = node.getnewaddress()
        node.sendtoaddress(fee_address, 0.01)
        other_bls = node.bls('generate')['secret']
        assert_raises_rpc_error(-8, "the operator key does not belong to the registered public key", node.protx,
                                'update_p384_key', mn.proTxHash, mn.keyOperatorP384, other_bls, fee_address)
        self.register_p384_keys()
        # one key can't serve two masternodes
        assert_raises_rpc_error(-1, "bad-protx-dup-p384-key", node.protx, 'update_p384_key', self.mninfo[1].proTxHash,
                                mn.keyOperatorP384, self.mninfo[1].keyOperator, fee_address)
        # no P-384 DKG runs before its stage
        assert 'llmq_p384_chainlocks' not in node.quorum('list')

    def test_quorum_formation(self):
        node = self.nodes[0]
        self.log.info("A P-384 quorum forms next to the BLS quorum of the same DKG round")
        height = node.getblockcount()
        assert height < ACTIVATION_HEIGHT + DKG_DELAY
        self.generate(node, ACTIVATION_HEIGHT + DKG_DELAY - height)
        self.mine_until_mns_confirmed_for_next_dkg()
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_p384_chainlocks", llmq_type=LLMQ_P384_CHAINLOCKS)
        assert quorum_hash in node.quorum('list')['llmq_test']

        info = node.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)
        assert_equal(info['scheme'], 'p384tvrf')
        assert_equal(len(info['members']), self.llmq_size)
        commitment = node.getblock(info['minedBlock'], 2)['tx']
        [commitment] = [tx['qcTx']['commitment'] for tx in commitment
                        if tx['type'] == 6 and tx['qcTx']['commitment']['llmqType'] == LLMQ_P384_CHAINLOCKS]
        assert_equal(commitment['version'], 5)
        assert_equal(commitment['quorumPublicKey'], info['quorumPublicKey'])

        self.log.info("The commitment verifies with the Python implementation")
        vvec_hex = commitment['verificationVector']
        assert_equal(len(vvec_hex), self.llmq_threshold)
        assert_equal(vvec_hex[0], info['quorumPublicKey'])
        vvec = [p384.point_from_bytes(bytes.fromhex(point)) for point in vvec_hex]
        valid_members = bits_from_hex(commitment['validMembers'], self.llmq_size)
        signers = bits_from_hex(commitment['signers'], self.llmq_size)
        assert_equal(sum(valid_members), self.llmq_size)
        commitment_hash = p384_commitment_hash(LLMQ_P384_CHAINLOCKS, quorum_hash, valid_members, vvec_hex)
        assert tvrf.verify_certificate(vvec, self.llmq_size, commitment_hash, bytes.fromhex(commitment['quorumSig']))
        members_sigs = bytes.fromhex(commitment['membersSig'])
        assert_equal(len(members_sigs), 96 * sum(signers))
        signer_members = [member for member, signed in zip(info['members'], signers) if signed]
        for n, member in enumerate(signer_members):
            operator_key = p384.point_from_bytes(bytes.fromhex(member['pubKeyOperatorP384']))
            assert tvrf.ecdsa_verify(operator_key, commitment_hash, members_sigs[96 * n:96 * (n + 1)])
        for i, member in enumerate(info['members']):
            assert member['valid']
            assert_equal(member['pubKeyShare'], p384.point_to_bytes(tvrf.eval_verification_vector(vvec, i)).hex())

        self.log.info("Every member holds the secret share that matches its public share")
        for mn in self.mninfo:
            mn_info = mn.get_node(self).quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash, True)
            [index] = [i for i, member in enumerate(mn_info['members']) if member['proTxHash'] == mn.proTxHash]
            share = int(mn_info['secretKeyShare'], 16)
            assert_equal(p384.point_to_bytes(p384.point_mul(share, p384.G)).hex(), mn_info['members'][index]['pubKeyShare'])
        return quorum_hash

    def test_signing(self, quorum_hash):
        self.log.info("A threshold of members signs: one short gives nothing, the threshold gives a certificate")
        request_id = "%064x" % 0x384
        msg_hash = "%064x" % 0x3840
        info = self.nodes[0].quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)
        vvec = [p384.point_from_bytes(bytes.fromhex(m['pubKeyShare'])) for m in info['members']]
        sign_hash = hash256(bytes([LLMQ_P384_CHAINLOCKS]) + ser_uint256(int(quorum_hash, 16)) +
                            ser_uint256(int(request_id, 16)) + ser_uint256(int(msg_hash, 16)))
        nodes = [mn.get_node(self) for mn in self.mninfo]

        def has_recsig(expected):
            return all(node.quorum("hasrecsig", LLMQ_P384_CHAINLOCKS, request_id, msg_hash) == expected for node in nodes)

        # a share made without submitting verifies against the member's public share
        share = nodes[0].quorum("sign", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, quorum_hash, False)
        assert_equal(share['signHash'], sign_hash[::-1].hex())
        assert tvrf.verify_partial(vvec[share['quorumMember']], sign_hash, bytes.fromhex(share['signature']))

        for node in nodes[:self.llmq_threshold - 1]:
            assert node.quorum("sign", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, quorum_hash)
        self.bump_mocktime(5)
        assert not self.wait_until(lambda: not has_recsig(False), timeout=3, do_assert=False)
        assert nodes[self.llmq_threshold - 1].quorum("sign", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, quorum_hash)
        self.wait_for_recovered_sig(request_id, msg_hash, llmq_type=LLMQ_P384_CHAINLOCKS)

        self.log.info("Every node's certificate verifies in Python and combines to the same VRF output")
        recsigs = [node.quorum("getrecsig", LLMQ_P384_CHAINLOCKS, request_id, msg_hash) for node in nodes]
        commitment_vvec = self.p384_verification_vector(quorum_hash)
        for recsig in recsigs:
            assert_equal(recsig['scheme'], 'p384tvrf')
            cert = bytes.fromhex(recsig['sig'])
            assert_equal(len(cert), 1 + 1 + self.llmq_threshold * tvrf.PARTIAL_EVAL_SIZE)
            assert tvrf.verify_certificate(commitment_vvec, self.llmq_size, sign_hash, cert)
            assert_equal(tvrf.combine(cert).hex(), recsig['vrfOutput'])
            assert_equal(recsig['vrfOutput'], recsigs[0]['vrfOutput'])

        self.log.info("'quorum verify' accepts the certificate and refuses changed ones")
        node = self.nodes[0]
        cert = bytes.fromhex(recsigs[0]['sig'])
        assert node.quorum("verify", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, cert.hex(), quorum_hash)
        assert node.quorum("verify", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, cert.hex())
        other_msg = "%064x" % 0x3841
        assert not node.quorum("verify", LLMQ_P384_CHAINLOCKS, request_id, other_msg, cert.hex(), quorum_hash)
        # one byte of the last response changed
        bad = cert[:-1] + bytes([cert[-1] ^ 1])
        assert not node.quorum("verify", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, bad.hex(), quorum_hash)
        # a certificate of fewer members than the threshold
        _, evals = tvrf.parse_certificate(cert)
        short = dict(list(evals.items())[:self.llmq_threshold - 1])
        short_cert = tvrf.ser_certificate(self.llmq_size, short)
        assert not node.quorum("verify", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, short_cert.hex(), quorum_hash)
        # the same evaluation twice is not an encoding of a certificate
        assert_raises_rpc_error(-8, "invalid signature format", node.quorum, "verify", LLMQ_P384_CHAINLOCKS, request_id,
                                msg_hash, (cert + cert[-tvrf.PARTIAL_EVAL_SIZE:]).hex(), quorum_hash)
        # a BLS signature is not one either, and a certificate is not a BLS signature
        assert_raises_rpc_error(-8, "invalid signature format", node.quorum, "verify", LLMQ_P384_CHAINLOCKS, request_id,
                                msg_hash, "00" * 96, quorum_hash)
        assert_raises_rpc_error(-8, "invalid signature format", node.quorum, "verify", 100, request_id, msg_hash, cert.hex())

    def p384_verification_vector(self, quorum_hash):
        node = self.nodes[0]
        info = node.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)
        [commitment] = [tx['qcTx']['commitment'] for tx in node.getblock(info['minedBlock'], 2)['tx']
                        if tx['type'] == 6 and tx['qcTx']['commitment']['llmqType'] == LLMQ_P384_CHAINLOCKS]
        return [p384.point_from_bytes(bytes.fromhex(point)) for point in commitment['verificationVector']]


if __name__ == '__main__':
    LLMQP384Test().main()
