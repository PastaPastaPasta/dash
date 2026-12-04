#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that holds InstantSend locks of a P-384 quorum reorganises to below the activation
of the p384tvrf deployment.

Blocks from before the activation are validated without the P-384 forms. A lock is not read
again for that: it keeps the form of the bytes it was built from, whatever block the thread
that looks at it is deciding about. So the node holds the same lock, by the same hash, on the
other chain; the lock binds the mempool and the blocks there (a lock that was taken binds
every block), also after a restart; and the transaction is mined on the chain the nodes end on.

ChainLocks are off from the start: a chain with a ChainLock above the fork is not left.
"""
from feature_llmq_p384_handover import ACTIVATION_HEIGHT, NAMING, SPORK_OFF, LLMQP384HandoverTest
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, softfork_active

FORK = ACTIVATION_HEIGHT - 20


class LLMQP384ReorgBelowTest(LLMQP384HandoverTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def run_test(self):
        node = self.nodes[0]
        holder, other, miner = self.nodes[1], self.nodes[2], self.nodes[3]
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF, self.nodes)
        # a coin that both chains have
        coin_tx = node.sendtoaddress(node.getnewaddress(), 2)
        # (without a lock a transaction is mined once it is ten minutes old)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(coin_tx, True)['confirmations'], 1)
        coin = next((coin_tx, out['n']) for out in node.getrawtransaction(coin_tx, True)['vout'] if out['value'] == 2)
        node.lockunspent(False, [{'txid': coin[0], 'vout': coin[1]}])
        assert node.getblockcount() < FORK
        self.to_height(FORK, self.nodes)

        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)
        self.to_height(NAMING, self.nodes)
        assert_equal(self.bls_locks(node), "handover")

        self.log.info("A payment of a coin from below the activation holds the lock of the P-384 quorum")
        raw = node.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {node.getnewaddress(): 1.999})
        paid = node.sendrawtransaction(node.signrawtransactionwithwallet(raw)['hex'])
        self.wait_for_instantlock(paid)
        self.wait_for_p384_locks([paid], self.nodes, timeout=120)
        lock = self.lock_bytes(holder, paid)
        assert_equal(self.scheme(holder, paid), 'p384tvrf')
        double_spend = self.conflicting(paid)

        self.log.info(f"Two nodes reorganise to a longer chain that forks at height {FORK}, below the activation")
        self.isolate(1, 2, 3)
        length = node.getblockcount() - FORK + 3
        # (the node that mines that chain is taken back by hand, which empties its mempool of
        # what the blocks it loses had put there: it is not one of the two)
        miner.invalidateblock(miner.getblockhash(FORK + 1))
        assert_equal(miner.getblockcount(), FORK)
        alt = [self.generateblock(miner, node.getnewaddress(), [], sync_fun=self.no_op)['hash'] for _ in range(length)]
        alt_hex = [miner.getblock(block_hash, 0) for block_hash in alt]
        for n in (holder, other):
            for block_hex in alt_hex:
                n.submitblock(block_hex)
            assert_equal((n.getbestblockhash(), n.getblockcount()), (alt[-1], FORK + length))
            # the same lock by the same hash, and the transaction is in the mempool again
            assert_equal(self.lock_bytes(n, paid), lock)
            self.wait_until(lambda: paid in n.getrawmempool(), timeout=30)
            assert self.reported_locked(n, paid)
            assert_equal(n.testmempoolaccept([double_spend])[0]['allowed'], False)

        self.log.info("The lock binds the blocks of that chain, also after a restart")
        assert_raises_rpc_error(None, "conflict-tx-lock", holder.generateblock, node.getnewaddress(), [double_spend], invalid_call=False)
        self.restart_node(1)
        force_finish_mnsync(holder)
        assert_equal(self.lock_bytes(holder, paid), lock)
        assert_equal(holder.getbestblockhash(), alt[-1])
        assert_equal(holder.testmempoolaccept([double_spend])[0]['allowed'], False)
        assert_raises_rpc_error(None, "conflict-tx-lock", holder.generateblock, node.getnewaddress(), [double_spend], invalid_call=False)

        self.log.info("Every node ends on one chain, with the payment mined")
        self.rejoin(1, 2, 3)
        self.bump_mocktime(1)
        tip = self.generate(holder, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: {n.getbestblockhash() for n in self.nodes} == {tip}, timeout=180)
        for n in self.nodes:
            assert_equal(n.getrawtransaction(paid, True)['confirmations'], 1)


if __name__ == '__main__':
    LLMQP384ReorgBelowTest().main()
