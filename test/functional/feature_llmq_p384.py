#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Quorums that sign with the P-384 threshold VRF (deployment p384tvrf).

Before the deployment activates nothing changes. After it, masternodes register
P-384 operator keys, P-384 quorums form next to the BLS ones, and what they
produce verifies with the independent Python implementation of the scheme.
"""

import copy
import struct
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.messages import (
    CBlock,
    CFinalCommitmentPayload,
    CMnEhf,
    CTransaction,
    hash256,
    ser_compact_size,
    ser_string,
    ser_uint256,
)
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, softfork_active
from test_framework import p384, tvrf

ACTIVATION_HEIGHT = 300
DKG_DELAY = 20
SIGNING_DELAY = 68
EXCLUSIVE_DELAY = 92
SHADOW_HEIGHT = ACTIVATION_HEIGHT + SIGNING_DELAY
EXCLUSIVE_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
EHF_START_OFFSET = 10 ** 7
TESTDUMMY_BIT = 28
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
            # the exclusive stage starts only on a chain where v24 is active
            args.append("-vbparams=v24:0:999999999999:200:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:1:0:0")
            # a new ChainLock in the coinbase every second block, so that both a new and a repeated one are seen
            args.append("-p384clcoinbaseinterval=2")
            # a deployment that masternodes activate, whose window opens only when the test moves time there
            args.append(f"-vbparams=testdummy:{TIME_GENESIS_BLOCK + EHF_START_OFFSET}:999999999999:0:4:4:4:5:1")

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
        self.test_shadow_chainlocks(quorum_hash)
        self.test_coinbase_rules()
        side_chainlock = self.sign_a_block_the_chain_leaves_behind()
        self.test_exclusive_chainlocks(quorum_hash)
        self.test_chainlock_of_an_unconnected_branch()
        self.test_no_bls_commitment_in_the_exclusive_stage()
        self.test_exclusive_ehf(quorum_hash)
        self.test_last_bls_chainlock_after_restart()
        self.test_late_bls_chainlock(side_chainlock)

    def test_before_activation(self):
        node = self.nodes[0]
        self.log.info("Before activation: BLS quorums and ChainLocks as always, nothing of P-384 accepted")
        assert not softfork_active(node, 'p384tvrf')
        assert 'stages' not in node.getdeploymentinfo()['deployments']['p384tvrf']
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
        stages = node.getdeploymentinfo()['deployments']['p384tvrf']['stages']
        rule = stages.pop('exclusive_rule')
        assert_equal(stages, {
            'stage': 'keys', 'bls_instantsend_locks': 'binding', 'keys_height': ACTIVATION_HEIGHT,
            'dkg_height': ACTIVATION_HEIGHT + DKG_DELAY, 'signing_height': SHADOW_HEIGHT})
        # The exclusive stage has no height until the chain decides it. This test's rule asks for
        # nothing (feature_llmq_p384_switch.py tests the rule), so its first check will pass.
        assert_equal({k: rule[k] for k in ('earliest_height', 'period', 'key_percent', 'needs_quorums', 'next_check_after_height')},
                     {'earliest_height': EXCLUSIVE_HEIGHT, 'period': 1, 'key_percent': 0, 'needs_quorums': False,
                      'next_check_after_height': EXCLUSIVE_HEIGHT - 2})
        assert_equal(rule['masternodes_with_key'], 0)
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


    def mine_without_dkg(self, count):
        """Mine blocks one by one with DKGs off, so that no session starts and fails for lack of time."""
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(node, 1)

    def chainlock_sign_hash(self, llmq_type, quorum_hash, height, block_hash):
        request_id = hash256(ser_string(b"clsig") + struct.pack("<i", height))
        return hash256(bytes([llmq_type]) + ser_uint256(int(quorum_hash, 16)) + request_id + ser_uint256(int(block_hash, 16)))

    def wait_for_p384_chainlock(self, block_hash, nodes=None, deciding=None):
        def check():
            for node in nodes or self.nodes:
                best = node.getbestchainlock() if node.getblockcount() else {}
                if best.get('p384', {}).get('blockhash') != block_hash:
                    return False
                if deciding is not None and best['deciding'] != deciding:
                    return False
            return True
        self.wait_until(check, timeout=30)

    def test_shadow_chainlocks(self, quorum_hash):
        node = self.nodes[0]
        self.log.info("Before the shadow stage no P-384 ChainLock exists and the coinbase has no P-384 fields")
        self.mine_without_dkg(SHADOW_HEIGHT - 1 - node.getblockcount())
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip)
        assert 'p384' not in node.getbestchainlock()
        assert 'p384BestCLOutput' not in node.getblock(tip, 2)['tx'][0]['cbTx']

        self.log.info("In the shadow stage both quorums lock each block, and the BLS ChainLock decides")
        assert_equal(node.getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage'], 'shadow')
        vvec = self.p384_verification_vector(quorum_hash)
        seen_new, seen_repeat = False, False
        previous_cbtx = None
        for _ in range(6):
            self.mine_without_dkg(1)
            tip = node.getbestblockhash()
            height = node.getblockcount()
            self.wait_for_chainlocked_block_all_nodes(tip)
            self.wait_for_p384_chainlock(tip, deciding='bls')
            best = node.getbestchainlock()
            assert_equal(best['blockhash'], tip)
            assert_equal(best['p384']['height'], height)
            proof = bytes.fromhex(best['p384']['proof'])
            sign_hash = self.chainlock_sign_hash(LLMQ_P384_CHAINLOCKS, quorum_hash, height, tip)
            assert tvrf.verify_certificate(vvec, self.llmq_size, sign_hash, proof)
            assert_equal(tvrf.combine(proof).hex(), best['p384']['vrfoutput'])
            for other in self.nodes:
                assert_equal(other.getbestchainlock()['p384']['vrfoutput'], best['p384']['vrfoutput'])

            cbtx = node.getblock(tip, 2)['tx'][0]['cbTx']
            assert_equal(cbtx['version'], 5)
            if previous_cbtx is not None and int(previous_cbtx['p384BestCLOutput'], 16) != 0:
                if cbtx['p384BestCLCertificate']:
                    seen_new = True
                    locked_height = height - cbtx['p384BestCLHeightDiff'] - 1
                    locked_hash = node.getblockhash(locked_height)
                    cert = bytes.fromhex(cbtx['p384BestCLCertificate'])
                    assert tvrf.verify_certificate(vvec, self.llmq_size, self.chainlock_sign_hash(
                        LLMQ_P384_CHAINLOCKS, quorum_hash, locked_height, locked_hash), cert)
                    assert_equal(tvrf.combine(cert).hex(), cbtx['p384BestCLOutput'])
                else:
                    seen_repeat = True
                    assert_equal(cbtx['p384BestCLHeightDiff'], previous_cbtx['p384BestCLHeightDiff'] + 1)
                    assert_equal(cbtx['p384BestCLOutput'], previous_cbtx['p384BestCLOutput'])
            previous_cbtx = cbtx
        assert seen_new and seen_repeat

        self.log.info("ChainLock RPCs take the P-384 proof")
        best = node.getbestchainlock()
        proof = best['p384']['proof']
        assert node.verifychainlock(best['p384']['blockhash'], proof)
        assert node.verifychainlock(best['p384']['blockhash'], proof, best['p384']['height'])
        assert node.verifychainlock(best['blockhash'], best['signature'])
        assert not node.verifychainlock(node.getblockhash(best['p384']['height'] - 1), proof)
        bad_proof = proof[:-2] + ('00' if proof[-2:] != '00' else '01')
        assert not node.verifychainlock(best['p384']['blockhash'], bad_proof)
        assert_raises_rpc_error(-8, "invalid signature", node.submitchainlock, best['p384']['blockhash'], bad_proof, best['p384']['height'] + 1)
        assert_equal(node.submitchainlock(best['p384']['blockhash'], proof, best['p384']['height']), best['p384']['height'])

    def test_coinbase_rules(self):
        node = self.nodes[0]
        self.log.info("The rules for the P-384 ChainLock in the coinbase are enforced")
        # A miner that never refreshes the ChainLock in its coinbases, so that newer ChainLocks pile up
        miner_mn = self.mninfo[0]
        self.restart_masternodes(mns=[miner_mn], extra_args=['-p384clcoinbaseinterval=100'])
        miner = miner_mn.get_node(self)
        self.mine_without_dkg(1)
        self.wait_for_mnauth(miner, 2)
        proofs = {}
        for _ in range(4):
            self.bump_mocktime(1)
            tip = self.generate(miner, 1)[0]
            self.wait_for_p384_chainlock(tip)
            best = node.getbestchainlock()['p384']
            proofs[best['height']] = (bytes.fromhex(best['proof']), bytes.fromhex(best['vrfoutput']))
        parent_height = node.getblockcount()
        parent_cbtx = node.getblock(tip, 2)['tx'][0]['cbTx']
        assert not parent_cbtx['p384BestCLCertificate']
        assert parent_cbtx['p384BestCLHeightDiff'] >= 4

        # The next block of that miner, as node 0 has not seen it, is changed and offered to node 0
        self.isolate_node(0)
        self.bump_mocktime(1)
        tip = self.generate(miner, 1, sync_fun=self.no_op)[0]
        block = CBlock()
        block.deserialize(BytesIO(bytes.fromhex(miner.getblock(tip, 0))))
        payload = block.vtx[0].vExtraPayload
        # version 5: everything up to the asset unlock root, then height difference, output, certificate
        head_size = 2 + 4 + 32 + 32 + 1 + 96 + 8 + 32
        repeat_diff = parent_cbtx['p384BestCLHeightDiff'] + 1
        repeated_output = bytes.fromhex(parent_cbtx['p384BestCLOutput'])
        assert_equal(payload[head_size:], ser_compact_size(repeat_diff) + repeated_output + b'\x00')

        def offer(diff, output, cert):
            block.vtx[0].vExtraPayload = payload[:head_size] + ser_compact_size(diff) + output + (cert or b'\x00')
            block.vtx[0].rehash()
            block.hashMerkleRoot = block.calc_merkle_root()
            block.solve()
            return node.submitblock(block.serialize().hex())

        def proof(diff):
            return proofs[parent_height - diff]

        # a ChainLock the chain has not carried: the block before (difference 0) or the one before that (1)
        assert_equal(offer(2, proof(2)[1], proof(2)[0]), "bad-cbtx-p384-stale-clsig")
        assert_equal(offer(3, proof(3)[1], proof(3)[0]), "bad-cbtx-p384-stale-clsig")
        # its certificate must be for that block, be there, and combine to the output
        assert_equal(offer(0, proof(1)[1], proof(1)[0]), "bad-cbtx-p384-invalid-clsig")
        assert_equal(offer(0, proof(0)[1], proof(0)[0][:-1] + bytes([proof(0)[0][-1] ^ 1])), "bad-cbtx-p384-invalid-clsig")
        assert_equal(offer(0, proof(1)[1], proof(0)[0]), "bad-cbtx-p384-output")
        assert_equal(offer(0, proof(0)[1], None), "bad-cbtx-p384-no-cert")
        # the previous one again: the same output, no certificate
        assert_equal(offer(repeat_diff, proof(0)[1], None), "bad-cbtx-p384-repeat")
        assert_equal(offer(repeat_diff, repeated_output, proof(0)[0]), "bad-cbtx-p384-repeat")
        # never an older one, and never none after one
        assert_equal(offer(repeat_diff + 1, repeated_output, None), "bad-cbtx-p384-older-clsig")
        assert_equal(offer(0, bytes(49), None), "bad-cbtx-p384-null-clsig")
        # and never one for a height that does not exist
        assert_equal(offer(parent_height + 1, repeated_output, None), "bad-cbtx-p384-cldiff")
        assert_equal(node.getblockcount(), parent_height)

        # the miner could as well have taken either of the two newest
        assert_equal(offer(1, proof(1)[1], proof(1)[0]), None)
        assert_equal(node.getblockcount(), parent_height + 1)
        node.invalidateblock(node.getbestblockhash())
        assert_equal(offer(0, proof(0)[1], proof(0)[0]), None)
        node.invalidateblock(node.getbestblockhash())
        assert_equal(node.getblockcount(), parent_height)

        self.reconnect_isolated_node(0, 1)
        for i in range(2, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), tip)
        # Node 0 was cut off while the ChainLock of this block was made. A node in that position
        # hears of it with the next block at the latest, as with BLS.
        self.bump_mocktime(1)
        tip = self.generate(miner, 1)[0]
        self.wait_for_p384_chainlock(tip)

    def test_exclusive_chainlocks(self, quorum_hash):
        node = self.nodes[0]
        self.log.info("From the exclusive stage only the P-384 ChainLock is made, and it decides")
        # A member signs with the share of a BLS quorum it is asked for by hash, while the BLS quorums are in use
        member = self.mninfo[0].get_node(self)
        request_id, msg_hash = "%064x" % 0x384001, "%064x" % 0x384002
        assert_equal(node.getblockcount() < EXCLUSIVE_HEIGHT - 1, True)
        assert_equal(member.quorum('sign', 100, request_id, msg_hash, quorum_hash, False)['quorumHash'], quorum_hash)
        self.mine_without_dkg(EXCLUSIVE_HEIGHT - 1 - node.getblockcount())
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.wait_until(lambda: node.getbestchainlock()['height'] == EXCLUSIVE_HEIGHT - 1)
        last_bls = node.getbestchainlock()
        stages = node.getdeploymentinfo()['deployments']['p384tvrf']['stages']
        assert_equal(stages['stage'], 'exclusive')
        assert_equal(stages['exclusive_height'], EXCLUSIVE_HEIGHT)
        assert 'next_check_after_height' not in stages['exclusive_rule']
        assert_equal(last_bls['height'], EXCLUSIVE_HEIGHT - 1)
        assert_equal(last_bls['deciding'], 'bls')
        for _ in range(4):
            self.mine_without_dkg(1)
            tip = node.getbestblockhash()
            self.wait_for_p384_chainlock(tip, deciding='p384tvrf')
            self.wait_for_chainlocked_block_all_nodes(tip)
            best = node.getbestchainlock()
            # the BLS fields stay at the last BLS ChainLock
            assert_equal(best['height'], EXCLUSIVE_HEIGHT - 1)
            assert_equal(best['signature'], last_bls['signature'])
            cbtx = node.getblock(tip, 2)['tx'][0]['cbTx']
            assert_equal(cbtx['bestCLSignature'], last_bls['signature'])
            assert_equal(cbtx['bestCLHeightDiff'], node.getblockcount() - EXCLUSIVE_HEIGHT)

        self.log.info("A retired BLS quorum signs nothing, also when it is named: the share is not made")
        assert_raises_rpc_error(-8, "failed to create sigShare", member.quorum, 'sign', 100, request_id, msg_hash, quorum_hash, False)
        # the P-384 quorum of the same block does
        assert_equal(member.quorum('sign', LLMQ_P384_CHAINLOCKS, request_id, msg_hash, quorum_hash, False)['quorumHash'], quorum_hash)

        self.log.info("The P-384 ChainLock is enforced: a node that invalidates the locked block returns to it")
        locked = node.getbestblockhash()
        other = self.nodes[1]
        other.invalidateblock(locked)

        def back_on_locked_block():
            self.bump_mocktime(5, nodes=[other])
            return other.getbestblockhash() == locked
        self.wait_until(back_on_locked_block, timeout=30)

    def test_chainlock_of_an_unconnected_branch(self):
        """With a check after every block, every block of a branch that this node has not connected is a
        check it has not made. The stage had started before the fork, so the ChainLock's role is known."""
        node, miner = self.nodes[0], self.nodes[1]
        self.log.info("A P-384 ChainLock of a block on a branch that this node never connected makes it switch")
        fork_height = node.getblockcount()
        self.isolate_node(0)
        own = self.generate(node, 3, sync_fun=self.no_op)
        self.bump_mocktime(1, nodes=self.nodes[1:])
        locked = self.generate(miner, 2, sync_fun=lambda: self.sync_blocks(self.nodes[1:]))[-1]
        self.wait_for_p384_chainlock(locked, nodes=self.nodes[1:], deciding='p384tvrf')
        best = miner.getbestchainlock()['p384']
        assert_equal((best['blockhash'], best['height']), (locked, fork_height + 2))
        self.reconnect_isolated_node(0, 1)
        # The other branch has less work: node 0 learns its headers and stays where it is
        self.wait_until(lambda: any(tip['hash'] == locked for tip in node.getchaintips()))
        node.submitchainlock(locked, best['proof'], best['height'])
        self.wait_until(lambda: node.getbestblockhash() == locked)
        assert own[0] != node.getblockhash(fork_height + 1)
        for i in range(2, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        self.wait_for_p384_chainlock(locked, deciding='p384tvrf')

    def test_last_bls_chainlock_after_restart(self):
        self.log.info("A node that restarts in the exclusive stage learns the last BLS ChainLock from the coinbase")
        node = self.nodes[0]
        last_bls = node.getbestchainlock()
        assert_equal(last_bls['height'], EXCLUSIVE_HEIGHT - 1)
        mn = self.mninfo[0]
        self.restart_masternodes(mns=[mn])
        restarted = mn.get_node(self)
        assert 'signature' not in restarted.getbestchainlock() if restarted.getblockcount() and self.has_chainlock(restarted) else True
        self.mine_without_dkg(1)
        self.wait_until(lambda: self.has_chainlock(restarted) and
                        restarted.getbestchainlock().get('signature') == last_bls['signature'], timeout=30)
        assert_equal(restarted.getbestchainlock()['height'], EXCLUSIVE_HEIGHT - 1)

    def sign_a_block_the_chain_leaves_behind(self):
        """A block before the exclusive stage that the BLS quorum signs as a ChainLock and that the
        chain then leaves behind: what a BLS ChainLock of another history looks like."""
        node = self.nodes[0]
        member = self.mninfo[0].get_node(self)
        assert node.getblockcount() + 4 < EXCLUSIVE_HEIGHT
        self.isolate_node(0)
        side = self.generate(node, 1, sync_fun=self.no_op)[0]
        height = node.getblockcount()
        # The members sign a request when they are asked. No masternode has a block at this height
        # yet, and none will sign another block at it.
        request_id = hash256(ser_string(b"clsig") + struct.pack("<i", height))[::-1].hex()
        for mn in self.mninfo:
            mn.get_node(self).quorum('sign', 100, request_id, side)
        self.wait_for_recovered_sig(request_id, side)
        signature = member.quorum('getrecsig', 100, request_id, side)['sig']
        self.bump_mocktime(1, nodes=self.nodes[1:])
        self.generate(self.nodes[1], 2, sync_fun=lambda: self.sync_blocks(self.nodes[1:]))
        self.reconnect_isolated_node(0, 1)
        for i in range(2, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        assert node.getblockhash(height) != side
        return {'height': height, 'blockhash': side, 'signature': signature}

    def test_late_bls_chainlock(self, side):
        """Once a P-384 ChainLock decides, a BLS ChainLock that a node learns late decides nothing. It
        is kept as the last BLS ChainLock, which the coinbase carries, if its block is an ancestor
        of the locked block, and not otherwise: a miner that kept another would build a block
        that its own validation refuses."""
        node = self.nodes[0]
        # a node that the test before did not restart, once it holds both ChainLocks
        source = self.mninfo[-1].get_node(self)
        self.wait_for_p384_chainlock(node.getbestblockhash(), nodes=[source], deciding='p384tvrf')
        self.wait_until(lambda: source.getbestchainlock().get('height') == EXCLUSIVE_HEIGHT - 1)
        best = source.getbestchainlock()
        assert_equal((best['deciding'], best['height']), ('p384tvrf', EXCLUSIVE_HEIGHT - 1))
        assert side['height'] < EXCLUSIVE_HEIGHT - 1
        self.log.info("A node that holds no BLS ChainLock gets one of a block of another history after the P-384 ChainLock: not kept")
        # the node starts again cut off and holds no ChainLock at all; the side block is in its index
        self.restart_node(0, extra_args=node.extra_args + ["-networkactive=0"])
        assert not self.has_chainlock(node)
        assert_equal(node.submitchainlock(best['p384']['blockhash'], best['p384']['proof'], best['p384']['height']), best['p384']['height'])
        assert 'signature' not in node.getbestchainlock()
        assert_equal(node.verifychainlock(side['blockhash'], side['signature'], side['height']), True)
        assert node.submitchainlock(side['blockhash'], side['signature'], side['height']) < side['height']
        assert 'signature' not in node.getbestchainlock()

        self.log.info("The BLS ChainLock of an ancestor of the locked block is kept as the last BLS ChainLock")
        assert_equal(node.submitchainlock(best['blockhash'], best['signature'], best['height']), EXCLUSIVE_HEIGHT - 1)
        kept = node.getbestchainlock()
        assert_equal((kept['blockhash'], kept['signature'], kept['deciding']), (best['blockhash'], best['signature'], 'p384tvrf'))
        assert_equal(kept['p384']['blockhash'], best['p384']['blockhash'])
        # and it is what the node puts into the coinbase of a block it mines
        tip = self.generate(node, 1, sync_fun=self.no_op)[0]
        cbtx = node.getblock(tip, 2)['tx'][0]['cbTx']
        assert_equal(cbtx['bestCLSignature'], best['signature'])
        assert_equal(node.getblockcount() - 1 - cbtx['bestCLHeightDiff'], EXCLUSIVE_HEIGHT - 1)

        node.setnetworkactive(True)
        for i in range(1, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()

    def has_chainlock(self, node):
        try:
            node.getbestchainlock()
            return True
        except JSONRPCException:
            return False

    def test_no_bls_commitment_in_the_exclusive_stage(self):
        node = self.nodes[0]
        miner = self.mninfo[0].get_node(self)
        self.log.info("A block of the exclusive stage with a commitment of a BLS quorum type is invalid")
        # Whoever can forge BLS signatures could have a commitment mined that calls honest masternodes
        # invalid members. Not even the null commitment of a retired type is allowed.
        height = node.getblockcount() + 1
        self.isolate_node(0)
        self.bump_mocktime(1)
        tip = self.generate(miner, 1, sync_fun=self.no_op)[0]
        block = CBlock()
        block.deserialize(BytesIO(bytes.fromhex(miner.getblock(tip, 0))))
        # the miner's block has commitments of P-384 types at most (the quorum type follows two versions and the height)
        assert all(tx.vExtraPayload[8] >= LLMQ_P384_CHAINLOCKS for tx in block.vtx if tx.nType == 6)

        qc = CFinalCommitmentPayload()
        qc.nVersion = 1
        qc.nHeight = height
        qc.commitment.nVersion = 3
        qc.commitment.llmqType = 100  # llmq_test
        qc.commitment.quorumHash = int(node.getblockhash(height - 1 - (height - 1) % 24), 16)
        qc.commitment.signers = [False] * self.llmq_size
        qc.commitment.validMembers = [False] * self.llmq_size
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = 6
        tx.vExtraPayload = qc.serialize()
        tx.rehash()
        with_commitment = copy.deepcopy(block)
        with_commitment.vtx.append(tx)
        with_commitment.hashMerkleRoot = with_commitment.calc_merkle_root()
        with_commitment.solve()
        assert_equal(node.submitblock(with_commitment.serialize().hex()), "bad-qc-retired")
        assert_equal(node.getblockcount(), height - 1)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), tip)

        self.reconnect_isolated_node(0, 1)
        for i in range(2, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        # as in test_coinbase_rules: the ChainLock of the next block reaches every node
        self.bump_mocktime(1)
        tip = self.generate(miner, 1)[0]
        self.wait_for_p384_chainlock(tip, deciding='p384tvrf')

    def test_exclusive_ehf(self, quorum_hash):
        node = self.nodes[0]
        self.log.info("In the exclusive stage the P-384 quorum signs the EHF signal, and a BLS-signed one is refused")
        assert_equal(node.getdeploymentinfo()['deployments']['testdummy']['bip9']['status'], 'defined')
        self.bump_mocktime(TIME_GENESIS_BLOCK + EHF_START_OFFSET - self.mocktime + 1, update_schedulers=False)

        def signal_in_block():
            self.bump_mocktime(1)
            # (every member makes the signal with the evaluations it has, and a node holds the
            # first form it sees: the mempools differ until one is mined)
            block = node.getblock(self.generate(node, 1, sync_fun=self.sync_blocks)[0], 2)
            return [tx['mnhfTx'] for tx in block['tx'] if tx['type'] == 7]
        signals = []
        for _ in range(30):
            signals = signal_in_block()
            if signals:
                break
        [signal] = signals
        assert_equal(signal['version'], 2)
        assert_equal(signal['signal']['versionBit'], TESTDUMMY_BIT)
        assert_equal(signal['signal']['scheme'], 'p384tvrf')
        assert_equal(signal['signal']['quorumHash'], quorum_hash)
        cert = bytes.fromhex(signal['signal']['sig'])
        assert_equal(len(cert), 1 + 1 + self.llmq_threshold * tvrf.PARTIAL_EVAL_SIZE)

        # the same request signed by the BLS quorum type, as before the deployment. Its quorums are
        # retired in this stage; the one that formed at the same block as the P-384 quorum is named.
        assert 'llmq_test' not in node.quorum('list')
        bls_signal = CMnEhf(version=1, versionBit=TESTDUMMY_BIT, quorumHash=int(quorum_hash, 16), quorumSig=b'\x00' * 96)
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = 7
        tx.vExtraPayload = bls_signal.serialize()
        assert_raises_rpc_error(-26, "bad-mnhf-bls-exclusive", node.sendrawtransaction, tx.serialize().hex())

        self.log.info("The signal counts: the deployment it carries locks in")
        self.wait_until(lambda: signal_in_block() == [] and
                        node.getdeploymentinfo()['deployments']['testdummy']['bip9']['status'] in ('locked_in', 'active'), timeout=60)


if __name__ == '__main__':
    LLMQP384Test().main()
