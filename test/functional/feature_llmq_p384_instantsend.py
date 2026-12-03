#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend under the p384tvrf deployment.

The P-384 InstantSend quorum type rotates like the BLS one. Until the exclusive
stage transactions are locked by the BLS quorums as always; from it they are
locked by the P-384 quorums, with a version 2 lock that carries a certificate.
"""

from test_framework.messages import hash256, ser_compact_size, ser_string, ser_uint256, tx_from_hex
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, softfork_active
from test_framework import p384, tvrf

ACTIVATION_HEIGHT = 200
DKG_DELAY = 8
SIGNING_DELAY = 16
EXCLUSIVE_DELAY = 180
EXCLUSIVE_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
LLMQ_TEST_DIP0024 = 103
LLMQ_P384_INSTANTSEND = 121


class LLMQP384InstantSendTest(DashTestFramework):
    def set_test_params(self):
        self.set_dash_test_params(5, 4)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def lock_request(self, txid):
        """The request id of the lock of a transaction and the outpoints it pins."""
        tx = tx_from_hex(self.nodes[0].getrawtransaction(txid))
        data = ser_string(b"islock") + ser_compact_size(len(tx.vin))
        for txin in tx.vin:
            data += txin.prevout.serialize()
        return hash256(data), [txin.prevout for txin in tx.vin]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()

        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')

        self.log.info("The P-384 InstantSend quorums form by rotation next to the BLS ones")
        (quorum_0, quorum_1) = self.mine_cycle_quorum()
        quorums = node.quorum('list')
        assert_equal(sorted(quorums['llmq_p384_instantsend']), sorted(quorums['llmq_test_dip0024']))
        assert_equal(len(quorums['llmq_p384_instantsend']), 2)
        for quorum_hash in quorums['llmq_p384_instantsend']:
            bls_info = node.quorum('info', LLMQ_TEST_DIP0024, quorum_hash)
            p384_info = node.quorum('info', LLMQ_P384_INSTANTSEND, quorum_hash)
            # the selection is salted with the quorum type: the same masternodes here, in another order
            assert_equal(sorted(m['proTxHash'] for m in p384_info['members']), sorted(m['proTxHash'] for m in bls_info['members']))
            assert_equal(p384_info['quorumIndex'], bls_info['quorumIndex'])
            assert all(member['valid'] for member in p384_info['members'])
        assert node.getblockcount() < EXCLUSIVE_HEIGHT - 1

        self.log.info("Before the exclusive stage a transaction gets a BLS lock")
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        [lock] = node.getislocks([txid])
        assert 'scheme' not in lock
        assert_equal(len(lock['signature']), 192)

        self.log.info("From the exclusive stage a transaction gets a P-384 lock")
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, EXCLUSIVE_HEIGHT - 1 - node.getblockcount())
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        for other in self.nodes:
            [lock] = other.getislocks([txid])
            assert_equal(lock['scheme'], 'p384tvrf')
        cert = bytes.fromhex(lock['signature'])

        self.log.info("The lock's certificate verifies in Python against the quorum of its cycle")
        request_id, _ = self.lock_request(txid)
        signers = None
        for quorum_hash in quorums['llmq_p384_instantsend']:
            info = node.quorum('info', LLMQ_P384_INSTANTSEND, quorum_hash)
            sign_hash = hash256(bytes([LLMQ_P384_INSTANTSEND]) + ser_uint256(int(quorum_hash, 16)) + request_id +
                                ser_uint256(int(txid, 16)))
            shares = [p384.point_from_bytes(bytes.fromhex(m['pubKeyShare'])) for m in info['members']]
            parsed = tvrf.parse_certificate(cert)
            assert parsed is not None
            if all(tvrf.verify_partial(shares[i], sign_hash, e) for i, e in parsed[1].items()):
                signers = sorted(parsed[1])
        assert signers is not None
        assert_equal(len(signers), 3)
        assert node.verifyislock(request_id[::-1].hex(), txid, cert.hex())
        other_txid = node.sendtoaddress(node.getnewaddress(), 1)
        assert not node.verifyislock(request_id[::-1].hex(), other_txid, cert.hex())

        self.log.info("The BLS quorums no longer sign for a transaction")
        self.wait_for_instantlock(other_txid)
        other_request, outpoints = self.lock_request(other_txid)
        for mn in self.mninfo:
            mn_node = mn.get_node(self)
            assert mn_node.quorum("hasrecsig", LLMQ_P384_INSTANTSEND, other_request[::-1].hex(), other_txid)
            assert not mn_node.quorum("hasrecsig", LLMQ_TEST_DIP0024, other_request[::-1].hex(), other_txid)

        self.log.info("A locked transaction is mined and a ChainLock follows")
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(other_txid, True)['confirmations'], 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        assert_equal(node.getbestchainlock()['deciding'], 'p384tvrf')


if __name__ == '__main__':
    LLMQP384InstantSendTest().main()
