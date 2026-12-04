#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The handover of InstantSend locks to the P-384 quorums with ChainLocks on
(see feature_llmq_p384_handover.py for the rules).

- A lock taken by one node at N - 1 and by another at N binds both alike.
- A node that rebuilds its chain state inside the handover (-reindex-chainstate) has no locks:
  it takes the locks made from then on like a node that stayed up, and the lock of an older
  transaction when it is offered it, since such a lock carries the BLS quorum's signature.
- The last BLS ChainLock, on block E - 1, is not the cut: the BLS quorums have stopped, nothing
  new is locked, and a competing block E - 1 that spends what is locked is refused.
- The cut is the first ChainLock of the exclusive stage, which is the P-384 quorums', and not
  before a minute has passed since block E - 1. From it the P-384 quorums lock alone, what was
  sent in between first.
- A node that restarts after its cut is past it at once, before it has heard of a block or a
  ChainLock again.
- A node that rebuilds its chain state after the cut is offered a BLS lock and does not take
  it; it takes the lock of the P-384 quorum.
"""

import time

from feature_llmq_p384_handover import ACTIVATION_HEIGHT, BLS_LOCKS_CUT_DELAY, E, NAMING, SPORK_OFF, LLMQP384HandoverTest
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, softfork_active


class LLMQP384HandoverChainLocksTest(LLMQP384HandoverTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def rebuild(self, index):
        victim = self.nodes[index]
        height = victim.getblockcount()
        self.restart_node(index, extra_args=self.extra_args[index] + ["-reindex-chainstate"])
        self.wait_until(lambda: victim.getblockcount() == height, timeout=300)
        force_finish_mnsync(victim)

    def run_test(self):
        node = self.nodes[0]
        late, rebuilt, miner = self.nodes[1], self.nodes[2], self.nodes[3]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 2)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        def chainlocked_block(nodes, empty=False):
            """A block (without the transactions of the mempool if `empty`) and its ChainLock on these nodes."""
            self.bump_mocktime(1)
            block_hash = self.empty_block(nodes) if empty else self.generate(node, 1, sync_fun=lambda: self.sync_blocks(nodes))[0]
            for n in nodes:
                self.wait_for_chainlocked_block(n, block_hash, timeout=60)
            return block_hash

        self.log.info("A lock made at tip N - 1 reaches one node there and another after it has connected the naming block")
        while node.getblockcount() < NAMING - 2:
            chainlocked_block(self.nodes)
        self.isolate(3)
        connected = [n for n in self.nodes if n is not miner]
        chainlocked_block(connected)
        assert_equal(node.getblockcount(), NAMING - 1)
        self.isolate(1)
        connected = [n for n in connected if n is not late]
        around = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(around, nodes=connected)
        around_bls = self.lock_bytes(node, around)
        assert_equal(around_bls[0], 1)
        naming = chainlocked_block(connected, empty=True)
        assert_equal(node.getblockcount(), NAMING)
        assert_equal(late.submitblock(node.getblock(naming, 0)), None)
        assert_equal((self.bls_locks(late), self.bls_locks(node)), ("handover", "handover"))
        self.offer(late, around, around_bls).peer_disconnect()
        self.wait_until(lambda: self.scheme(late, around) == 'bls', timeout=30)
        self.wait_for_p384_locks([around], connected, timeout=120)
        double_spend = self.conflicting(around)
        # both refuse the transaction and a block with it, one with the BLS lock and one with both
        for n in (late, node, rebuilt):
            assert self.reported_locked(n, around)
            assert_equal(n.testmempoolaccept([double_spend])[0]['allowed'], False)
            assert_raises_rpc_error(None, "conflict-tx-lock", n.generateblock, node.getnewaddress(), [double_spend], invalid_call=False)
        self.rejoin(1)
        connected = [n for n in self.nodes if n is not miner]
        self.sync_blocks(connected)

        self.log.info("A node rebuilds its chain state inside the handover: it has no locks, and takes them like a node that stayed up")
        self.rebuild(2)
        # (a node is not told of the blocks it connects while it rebuilds: it looks where it
        # stands within a second of the end)
        self.wait_until(lambda: self.bls_locks(rebuilt) == "handover", timeout=20)
        assert_equal(self.scheme(rebuilt, around), None)
        both = self.lock_bytes(node, around)
        assert_equal(both[0], 3)
        self.offer(rebuilt, around, both).peer_disconnect()
        self.wait_until(lambda: self.scheme(rebuilt, around) == 'p384tvrf', timeout=30)
        assert_equal(self.lock_bytes(rebuilt, around), both)
        self.rejoin(2)
        inside = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(inside, nodes=connected)
        self.wait_for_p384_locks([inside], connected, timeout=120)
        for n in (rebuilt, late):
            assert_equal(n.testmempoolaccept([double_spend])[0]['allowed'], False)

        self.log.info("The network goes to E - 2; the miner builds a block E - 1 that spends what a payment made there locks")
        while node.getblockcount() < E - 2:
            chainlocked_block(connected)
        for height in range(NAMING - 1, E - 1):
            miner.submitblock(node.getblock(node.getblockhash(height), 0))
        assert_equal(miner.getbestblockhash(), node.getbestblockhash())
        paid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(paid, nodes=connected)
        self.wait_for_p384_locks([paid], connected, timeout=120)
        paid_both = self.lock_bytes(node, paid)
        competing = self.generateblock(miner, node.getnewaddress(), [self.conflicting(paid)], sync_fun=self.no_op)['hash']
        competing_hex = miner.getblock(competing, 0)
        assert_equal(connected[0].submitblock(competing_hex), 'conflict-tx-lock')
        for n in connected:
            # (a node may have the block from a neighbour by the time it is given it, and may
            # not have finished looking at it)
            assert n.submitblock(competing_hex) in ('conflict-tx-lock', 'duplicate-invalid', 'duplicate', 'inconclusive')
            self.wait_until(lambda: self.status(n, competing) == 'invalid', timeout=20)
            assert_equal(n.getblockcount(), E - 2)

        self.log.info("Block E - 1 and its ChainLock, the last of the BLS quorums: they have stopped signing, and no node has cut")
        self.isolate(1)
        connected = [n for n in connected if n is not late]
        last = chainlocked_block(connected, empty=True)
        assert_equal(node.getblockcount(), E - 1)
        assert_equal(node.getbestchainlock()['deciding'], 'bls')
        assert_equal(late.submitblock(node.getblock(last, 0)), None)
        for n in connected + [late]:
            assert n.submitblock(competing_hex) is not None
            assert_equal(n.getbestblockhash(), last)
        gap = node.sendtoaddress(node.getnewaddress(), 1)
        # (neither the ChainLock of this block nor the time alone is the cut)
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        time.sleep(2)
        assert_equal([self.bls_locks(n) for n in connected + [late]], ["handover"] * (len(connected) + 1))
        assert_equal({self.scheme(n, gap) for n in connected}, {None})
        for mn in self.mninfo:
            with open(mn.get_node(self).debug_log_path, encoding='utf8') as log:
                assert not any(gap in line and "voted on input" in line for line in log)

        self.log.info("The first ChainLock of the exclusive stage is the P-384 quorums', and it is the cut")
        first = chainlocked_block(connected, empty=True)
        assert_equal((node.getblockcount(), node.getbestchainlock()['deciding']), (E, 'p384tvrf'))
        self.wait_until(lambda: [self.bls_locks(n) for n in connected] == ["retired"] * len(connected), timeout=20)
        # a node that has the block and not its ChainLock is before its cut
        assert_equal(late.submitblock(node.getblock(first, 0)), None)
        time.sleep(2)
        assert_equal(self.bls_locks(late), "handover")
        for n in connected + [late]:
            assert n.submitblock(competing_hex) is not None
            assert_equal(n.getbestblockhash(), first)

        self.log.info("The P-384 quorums lock alone from the cut, first what was sent since block E - 1; a node before its cut keeps such a lock for it")
        self.wait_for_p384_locks([gap], connected, timeout=60)
        assert_equal(self.lock_bytes(node, gap)[0], 2)
        after = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_p384_locks([after], connected, timeout=60)
        alone = self.lock_bytes(node, after)
        assert_equal(alone[0], 2)
        with late.assert_debug_log(["the lock of a P-384 quorum alone, before the cut: kept until then"]):
            self.offer(late, after, alone).peer_disconnect()
        assert_equal(self.scheme(late, after), None)
        self.rejoin(1)
        connected = [n for n in self.nodes if n is not miner]
        chainlocked_block(connected, empty=True)
        self.wait_until(lambda: self.bls_locks(late) == "retired", timeout=30)
        self.wait_until(lambda: self.bump_mocktime(1) or self.scheme(late, after) == 'p384tvrf', timeout=30)

        self.log.info("A node that restarts after its cut is past it at once")
        self.restart_node(1)
        assert_equal(late.getblockcount(), E + 1)
        assert_equal(self.bls_locks(late), "retired")
        self.connect_nodes(1, 0)
        force_finish_mnsync(late)

        self.log.info("A node rebuilds its chain state after the cut: a BLS lock it is offered is not taken, the P-384 quorum's is")
        self.rebuild(2)
        self.rejoin(2)
        chainlocked_block(connected, empty=True)
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        self.wait_until(lambda: self.bls_locks(rebuilt) == "retired", timeout=30)
        self.offer(rebuilt, paid, self.bls_lock_of(paid_both)).peer_disconnect()
        for _ in range(4):
            self.bump_mocktime(1)
            time.sleep(0.5)
        assert self.scheme(rebuilt, paid) != 'bls'
        self.offer(rebuilt, paid, paid_both).peer_disconnect()
        self.wait_until(lambda: self.scheme(rebuilt, paid) == 'p384tvrf', timeout=30)
        assert_equal(rebuilt.testmempoolaccept([self.conflicting(paid)])[0]['allowed'], False)

        self.log.info("Every node is on one chain, and the payments are mined")
        self.rejoin(3)
        tip = chainlocked_block(self.nodes)
        assert_equal({n.getbestblockhash() for n in self.nodes}, {tip})
        assert_equal(node.getblockhash(E), first)
        for txid in (around, inside, paid, gap, after):
            assert_equal(node.getrawtransaction(txid, True)['chainlock'], True)


if __name__ == '__main__':
    LLMQP384HandoverChainLocksTest().main()
