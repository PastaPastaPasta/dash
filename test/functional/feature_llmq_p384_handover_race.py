#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Payments sent in the last moments before block E - 1, with ChainLocks on
(see feature_llmq_p384_handover.py for the rules).

The BLS quorums stop signing for transactions when a member's tip is block E - 1: no session is
started and no share is made from then on, by whatever path a request comes. What they were
signing can still be finished in the second or two after. The cut, where a node stops taking
their locks, is well after that: the first ChainLock of the exclusive stage, and not before a
minute has passed since block E - 1. So:

- no member makes a share of a BLS InstantSend quorum once its tip is block E - 1, and none
  starts a lock for a transaction whose input locks are recovered after that;
- no node refuses a lock that the BLS quorums made, and before any node has cut every node holds
  the same locks;
- what was not locked by then is locked by the P-384 quorums after the cut, with everything else.
"""

import re
import time

from feature_llmq_p384_handover import ACTIVATION_HEIGHT, BLS_LOCKS_CUT_DELAY, E, SPORK_OFF, LLMQP384HandoverTest
from test_framework.util import assert_equal, softfork_active

LLMQ_TEST_DIP0024 = 103


class LLMQP384HandoverRaceTest(LLMQP384HandoverTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--payments", dest="payments", type=int, default=40,
                            help="How many payments are sent just before block E - 1")

    def lines_after(self, node, marker):
        """The lines of a node's log after the first one that contains `marker`."""
        with open(node.debug_log_path, encoding='utf8', errors='replace') as log:
            lines = log.read().splitlines()
        at = next(i for i, line in enumerate(lines) if marker in line)
        return lines[at + 1:]

    def run_test(self):
        node = self.nodes[0]
        masternodes = [mn.get_node(self) for mn in self.mninfo]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()

        outputs = {node.getnewaddress(): 1 for _ in range(self.options.payments)}
        funding = node.sendmany("", outputs)
        coins = [(funding, out['n']) for out in node.getrawtransaction(funding, True)['vout'] if out['value'] == 1]
        self.bump_mocktime(10 * 60 + 1)
        while node.getblockcount() < E - 2:
            self.bump_mocktime(1)
            block_hash = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.nodes))[0]
            self.wait_for_chainlocked_block_all_nodes(block_hash, timeout=60)
        assert_equal([self.bls_locks(n) for n in self.nodes], ["handover"] * len(self.nodes))

        self.log.info(f"{len(coins)} payments are given to every node, and block E - 1 right behind them")
        payments = []
        for coin in coins:
            raw = node.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {node.getnewaddress(): 0.999})
            payments.append(node.signrawtransactionwithwallet(raw)['hex'])
        last_hex = self.generateblock(node, node.getnewaddress(), [], submit=False, sync_fun=self.no_op)['hex']
        txids = []
        for payment in payments:
            txids.append(node.sendrawtransaction(payment))
            for n in self.nodes[1:]:
                n.sendrawtransaction(payment)
        for n in self.nodes:
            # (a node may have had the block from a neighbour by the time it is given it)
            assert n.submitblock(last_hex) in (None, 'duplicate')
        last = node.getbestblockhash()
        assert_equal(node.getblockcount(), E - 1)
        for n in self.nodes:
            self.wait_for_chainlocked_block(n, last, timeout=60)
        assert_equal(node.getbestchainlock()['deciding'], 'bls')

        self.log.info("What the BLS quorums were signing is finished: every node holds the same locks, and none has cut")

        def held():
            return [[self.scheme(n, txid) is not None for n in self.nodes] for txid in txids]

        def settled():
            self.bump_mocktime(1)
            first = held()
            time.sleep(1)
            return first == held() and all(len(set(row)) == 1 for row in first)
        self.wait_until(settled, timeout=40, sleep=1)
        locked = [txid for txid, row in zip(txids, held()) if row[0]]
        unlocked = [txid for txid in txids if txid not in locked]
        self.log.info(f"  {len(locked)} of the payments hold a lock on every node, {len(unlocked)} on none")

        self.log.info("No member made a share of a BLS InstantSend quorum, or started a lock, once its tip was block E - 1")
        share = re.compile(r"\[\s*(\S+)\] .*created sigShare\..* llmqType=%d," % LLMQ_TEST_DIP0024)
        for mn_node in masternodes:
            after = self.lines_after(mn_node, f"UpdateTip: new best={last}")
            # (a share whose turn came just before the tip moved is logged just after: one for
            # each thread that makes them, at the most)
            threads = [match.group(1) for match in map(share.search, after) if match]
            assert all(threads.count(thread) <= 1 for thread in threads), threads
            assert not any("creating InstantSendLock" in line and f"llmqType={LLMQ_TEST_DIP0024}" in line for line in after)
            refused = sum(f"the BLS quorums of type {LLMQ_TEST_DIP0024} have stopped signing" in line for line in after)
            self.log.info(f"  a member: {len(threads)} shares were under way when its tip moved, {refused} requests got none after")
        assert_equal([self.bls_locks(n) for n in self.nodes], ["handover"] * len(self.nodes))

        self.log.info("The cut: the first ChainLock of the exclusive stage, a minute after block E - 1")
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        first = self.empty_block(self.nodes)
        for n in self.nodes:
            self.wait_for_chainlocked_block(n, first, timeout=60)
        assert_equal(node.getbestchainlock()['deciding'], 'p384tvrf')
        self.wait_until(lambda: [self.bls_locks(n) for n in self.nodes] == ["retired"] * len(self.nodes), timeout=20)

        self.log.info("Every payment holds the lock of the P-384 quorum on every node, and no node refused a lock of the BLS quorums")
        took = self.wait_for_p384_locks(txids, self.nodes, timeout=120 + 3 * len(txids))
        self.log.info(f"  after {took:.0f} s")
        for n in self.nodes:
            with open(n.debug_log_path, encoding='utf8', errors='replace') as log:
                text = log.read()
            assert "a BLS lock is not taken any more" not in text and "is not taken at this node's tip" not in text
            for txid in txids:
                assert self.reported_locked(n, txid)


if __name__ == '__main__':
    LLMQP384HandoverRaceTest().main()
