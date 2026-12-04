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
"""

from feature_llmq_p384 import ACTIVATION_HEIGHT, EHF_START_OFFSET, EXCLUSIVE_HEIGHT, TESTDUMMY_BIT, LLMQP384Test
from test_framework.blocktools import TIME_GENESIS_BLOCK
from test_framework.util import assert_equal


class LLMQP384EhfSwitchTest(LLMQP384Test):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def pending_signals(self, node):
        txs = [node.getrawtransaction(txid, True) for txid in node.getrawmempool()]
        return [tx['mnhfTx'] for tx in txs if tx['type'] == 7]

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

        self.log.info("The P-384 quorum signs the signal, and it is mined and counts")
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

        def counted():
            self.bump_mocktime(1)
            self.generate(node, 1)
            return node.getdeploymentinfo()['deployments']['testdummy']['bip9']['status'] in ('locked_in', 'active')
        self.wait_until(counted, timeout=60)


if __name__ == '__main__':
    LLMQP384EhfSwitchTest().main()
