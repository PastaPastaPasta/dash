#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An EHF signal that waits in the mempool when the exclusive stage of the P-384 deployment
starts (see feature_llmq_p384.py for the stages).

Masternodes sign the signal of a deployment with a BLS quorum while BLS quorums decide. Such a
signal is not valid in a block of the exclusive stage. One that has not been mined by then
leaves every mempool with the last block before the stage, the P-384 quorum signs the signal
anew, and that one is mined and counts.

A signal of a P-384 quorum is not unique for its deployment: other evaluations of the members
make another valid transaction with another id. A node holds one per version bit and none for a
bit whose signal is mined, and it says so before it verifies a certificate.
"""

import random
import struct

from feature_llmq_p384 import (
    ACTIVATION_HEIGHT,
    EHF_START_OFFSET,
    EXCLUSIVE_HEIGHT,
    LLMQ_P384_CHAINLOCKS,
    TESTDUMMY_BIT,
    LLMQP384Test,
)
from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.messages import hash256, ser_string, ser_uint256, tx_from_hex
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework import p384, tvrf


class LLMQP384EhfSwitchTest(LLMQP384Test):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def pending_signals(self, node):
        txs = [node.getrawtransaction(txid, True) for txid in node.getrawmempool()]
        return [tx['mnhfTx'] for tx in txs if tx['type'] == 7]

    def another_signal(self, raw, quorum_hash):
        """The same signal with other evaluations of the same members: another transaction."""
        tx = tx_from_hex(raw)
        head, cert = tx.vExtraPayload[:34], tx.vExtraPayload[34:]
        assert_equal(head[2:], ser_uint256(int(quorum_hash, 16)))
        members, evals = tvrf.parse_certificate(cert)
        # what the quorum signed: the transaction with the certificate empty
        tx.vExtraPayload = head + b'\x00'
        tx.rehash()
        request_id = hash256(ser_string(b"mnhf") + struct.pack("<Q", TESTDUMMY_BIT))
        sign_hash = hash256(bytes([LLMQ_P384_CHAINLOCKS]) + head[2:] + request_id + ser_uint256(tx.sha256))
        vvec = self.p384_verification_vector(quorum_hash)
        assert tvrf.verify_certificate(vvec, members, sign_hash, cert)
        shares = {}
        for mn in self.mninfo:
            info = mn.get_node(self).quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash, True)
            shares[[m['proTxHash'] for m in info['members']].index(mn.proTxHash)] = int(info['secretKeyShare'], 16)
        again = tvrf.ser_certificate(members, {i: tvrf.evaluate(shares[i], sign_hash, random.randrange(1, p384.N)) for i in evals})
        assert again != cert and tvrf.verify_certificate(vvec, members, sign_hash, again)
        tx.vExtraPayload = head + again
        tx.rehash()
        return tx

    def empty_block(self):
        self.bump_mocktime(1)
        return self.generateblock(self.nodes[0], self.nodes[0].getnewaddress(), [])['hash']

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.test_key_registration()
        quorum_hash = self.test_quorum_formation()
        self.mine_without_dkg(EXCLUSIVE_HEIGHT - 24 - node.getblockcount())
        assert_equal(node.getdeploymentinfo()['deployments']['testdummy']['bip9']['status'], 'defined')

        self.log.info("The window of a deployment that masternodes signal opens; the BLS quorum signs the signal, and no block takes it")
        self.bump_mocktime(TIME_GENESIS_BLOCK + EHF_START_OFFSET - self.mocktime + 1, update_schedulers=False)
        while node.getblockcount() < EXCLUSIVE_HEIGHT - 2:
            self.empty_block()
        self.wait_until(lambda: self.bump_mocktime(1) or len(self.pending_signals(node)) == 1, timeout=60)
        [pending] = self.pending_signals(node)
        assert_equal((pending['version'], pending['signal']['versionBit']), (1, TESTDUMMY_BIT))
        assert 'scheme' not in pending['signal'] or pending['signal']['scheme'] == 'bls'
        self.sync_mempools()
        # (the deployment starts with the block that takes a signal)
        assert_equal(node.getdeploymentinfo()['deployments']['testdummy']['bip9']['status'], 'defined')
        assert_equal(node.getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage'], 'shadow')

        self.log.info("The last block before the exclusive stage: the signal is gone from every mempool")
        self.empty_block()
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT - 1)
        self.sync_blocks()
        for n in self.nodes:
            self.wait_until(lambda: [signal for signal in self.pending_signals(n) if signal['version'] == 1] == [], timeout=20)
        assert_equal(node.getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage'], 'exclusive')

        self.log.info("The P-384 quorum signs the signal; the same signal with another certificate is not looked at")

        def p384_signals(n):
            return [txid for txid in n.getrawmempool() if n.getrawtransaction(txid, True)['mnhfTx']['version'] == 2]
        self.wait_until(lambda: self.bump_mocktime(1) or all(len(p384_signals(n)) >= 1 for n in self.nodes), timeout=60)
        # (every member that recovers the signature makes the transaction with the evaluations it
        # has, so there can be as many forms of the signal as members: a node holds the first)
        for _ in range(3):
            self.bump_mocktime(1)
        held = {n.index: p384_signals(n) for n in self.nodes}
        assert_equal([len(txids) for txids in held.values()], [1] * len(self.nodes))
        self.log.info(f"  {len({txids[0] for txids in held.values()})} forms of the signal are held by the {len(self.nodes)} nodes, one each")
        raw = node.getrawtransaction(held[0][0])
        other = self.another_signal(raw, quorum_hash)
        assert all(other.hash != txids[0] for txids in held.values())
        for n in self.nodes:
            assert_raises_rpc_error(-26, "mnhf-signal-known", n.sendrawtransaction, other.serialize().hex())
            assert_equal(p384_signals(n), held[n.index])

        self.log.info("It is mined and counts, and no other signal for the deployment is taken after")
        mined = []
        for _ in range(30):
            self.bump_mocktime(1)
            block = node.getblock(self.generate(node, 1)[0], 2)
            mined = [tx['mnhfTx'] for tx in block['tx'] if tx['type'] == 7]
            if mined:
                break
        [signal] = mined
        assert_equal((signal['version'], signal['signal']['versionBit'], signal['signal']['scheme'], signal['signal']['quorumHash']),
                     (2, TESTDUMMY_BIT, 'p384tvrf', quorum_hash))
        self.sync_blocks()
        for n in self.nodes:
            assert_raises_rpc_error(-26, "mnhf-signal-known", n.sendrawtransaction, self.another_signal(raw, quorum_hash).serialize().hex())
            assert_equal(self.pending_signals(n), [])

        def counted():
            self.bump_mocktime(1)
            self.generate(node, 1)
            return node.getdeploymentinfo()['deployments']['testdummy']['bip9']['status'] in ('locked_in', 'active')
        self.wait_until(counted, timeout=60)


if __name__ == '__main__':
    LLMQP384EhfSwitchTest().main()
