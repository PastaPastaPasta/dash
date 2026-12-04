#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Members of the quorums on either side of the two moments at which signing changes hands
(see feature_llmq_p384_handover.py for the rules).

- One member is a block behind when the others reach block E - 1. It still signs for a
  transaction with its share of the BLS quorum, the others do not, and nobody is scored: a share
  is valid whoever has stopped asking for it. The transaction waits for the cut.
- Members pass their cut at different times: each when it holds the first ChainLock of the
  exclusive stage and a minute has passed for it since block E - 1. Two of the four here are
  late by --late seconds. Until three have cut nothing is locked. When the third has cut, what
  was asked for in between is locked: the shares of the first two are still there. (A member
  drops a session a minute after its last new share. A request that waits longer than that for
  the member that completes it is not locked until it is mined; this test does not go there,
  since its nodes' clocks are set one by one and a node whose clock stands still keeps the
  shares.)
- A member that has not cut keeps the lock that the others made until it has. Nobody is scored
  for a share, an announcement or a lock that came from the other side of a cut.
"""

import time

from feature_llmq_p384_handover import ACTIVATION_HEIGHT, BLS_LOCKS_CUT_DELAY, E, SPORK_OFF, LLMQP384HandoverTest
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, set_node_times, softfork_active


class LLMQP384HandoverMembersTest(LLMQP384HandoverTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--late", dest="late", type=int, default=20,
                            help="How many seconds after the first two members the third passes its cut (less than 60)")

    def chainlocked_block(self, nodes, empty=False):
        self.bump_mocktime(1)
        block_hash = self.empty_block(nodes) if empty else self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(nodes))[0]
        for n in nodes:
            self.wait_for_chainlocked_block(n, block_hash, timeout=60)
        return block_hash

    def send_to_all(self, coin):
        """A transaction that spends the coin, given to every node (the nodes' clocks stand still, and relay with them)."""
        node = self.nodes[0]
        raw = node.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {node.getnewaddress(): 0.999})
        signed = node.signrawtransactionwithwallet(raw)['hex']
        txid = node.sendrawtransaction(signed)
        for n in self.nodes[1:]:
            try:
                n.sendrawtransaction(signed)
            except JSONRPCException as e:
                # (it had it from a neighbour)
                assert txid in n.getrawmempool(), e
        return txid

    def pongs(self):
        return {(n.index, peer['id']): peer['bytesrecv_per_msg'].get('pong', 0) for n in self.nodes for peer in n.getpeerinfo()}

    def announcements_settled(self):
        """Every node has been told of its tip, and has sent and been sent what is announced for it.
        (A ping goes out before the announcements of the same turn, and a pong comes back in order:
        after two rounds whatever was to be announced when this began has arrived.)"""
        for n in self.nodes:
            n.syncwithvalidationinterfacequeue()
        for _ in range(2):
            before = self.pongs()
            for n in self.nodes:
                n.ping()

            def answered():
                now = self.pongs()
                return all(now.get(connection, 0) > count for connection, count in before.items())
            self.wait_until(answered, timeout=30)

    def scored(self, nodes, log_from):
        """Lines in which one of these nodes scored a peer since `log_from` (node -> offset)."""
        lines = []
        for n in nodes:
            with open(n.debug_log_path, "rb") as log:
                log.seek(log_from[n])
                lines += [line for line in log.read().decode('utf8', errors='replace').splitlines() if "Misbehaving" in line]
        return lines

    def run_test(self):
        node = self.nodes[0]
        members = [mn.get_node(self) for mn in self.mninfo]
        behind, first_two, third, last = members[0], members[:2], members[2], members[3]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()
        funding = node.sendmany("", {node.getnewaddress(): 1 for _ in range(2)})
        coins = [(funding, out['n']) for out in node.getrawtransaction(funding, True)['vout'] if out['value'] == 1]
        self.bump_mocktime(10 * 60 + 1)
        while node.getblockcount() < E - 2:
            self.chainlocked_block(self.nodes)
        log_from = {n: n.debug_log_size(mode="rb") for n in members}

        self.log.info("Block E - 1 on every node but one member, which is a block behind: it signs with its BLS share, the others have stopped")
        # (a ChainLock would have it connect the block: they are off while it is behind)
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF, self.nodes)
        last_bls = self.empty_block(self.nodes)
        assert_equal(node.getblockcount(), E - 1)
        # (a neighbour that announced the block to the member after it had invalidated it would be scored for that)
        self.announcements_settled()
        behind.invalidateblock(last_bls)
        assert_equal(behind.getblockcount(), E - 2)
        one_behind = self.send_to_all(coins[0])
        for _ in range(6):
            self.bump_mocktime(1)
            time.sleep(0.5)
        with open(behind.debug_log_path, encoding='utf8', errors='replace') as log:
            assert any(one_behind in line and "voted on input" in line for line in log)
        for n in members[1:]:
            with open(n.debug_log_path, encoding='utf8', errors='replace') as log:
                assert not any(one_behind in line and "voted on input" in line for line in log)
        assert_equal({self.scheme(n, one_behind) for n in self.nodes}, {None})
        assert_equal(self.scored(members, log_from), [])
        behind.reconsiderblock(last_bls)
        self.wait_until(lambda: behind.getbestblockhash() == last_bls, timeout=20)
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", 0, self.nodes)

        self.log.info(f"Block E and its ChainLock; two members pass their cut, the other two are {self.options.late} s and more behind them")
        self.chainlocked_block(self.nodes, empty=True)
        assert_equal((node.getblockcount(), node.getbestchainlock()['deciding']), (E, 'p384tvrf'))
        time.sleep(2)
        assert_equal([self.bls_locks(n) for n in self.nodes], ["handover"] * len(self.nodes))
        # (for these two, and for the nodes that are no members, the minute has passed)
        early = [n for n in self.nodes if n not in (third, last)]
        self.mocktime += BLS_LOCKS_CUT_DELAY + 1
        set_node_times(early, self.mocktime)
        self.wait_until(lambda: [self.bls_locks(n) for n in early] == ["retired"] * len(early), timeout=20)
        assert_equal([self.bls_locks(n) for n in (third, last)], ["handover", "handover"])
        cut_at = time.time()

        self.log.info("  nothing is locked while two of four have cut")
        in_between = self.send_to_all(coins[1])
        waited = 0
        while waited < self.options.late:
            step = min(5, self.options.late - waited)
            self.mocktime += step
            set_node_times(early, self.mocktime)
            waited += step
            time.sleep(1)
        assert_equal({self.scheme(n, txid) for n in self.nodes for txid in (one_behind, in_between)}, {None})
        for n in first_two:
            with open(n.debug_log_path, encoding='utf8', errors='replace') as log:
                assert any(in_between in line and "voted on input" in line for line in log)

        self.log.info("  the third member passes its cut")
        set_node_times([third], self.mocktime)
        self.wait_until(lambda: self.bls_locks(third) == "retired", timeout=20)
        third_cut = time.time()
        nodes_cut = [n for n in self.nodes if n is not last]

        def locked(txids):
            for n in (*early, third):
                n.mockscheduler(1)
            return all(self.scheme(n, txid) == 'p384tvrf' for n in nodes_cut for txid in txids)
        self.wait_until(lambda: locked([one_behind, in_between]), timeout=90, sleep=0.5)
        self.log.info(f"  what was asked for in between is locked {time.time() - third_cut:.1f} s after it, {time.time() - cut_at:.1f} s after the first two cut")
        # the member that has not cut keeps what the others locked
        assert_equal(self.bls_locks(last), "handover")
        with open(last.debug_log_path, encoding='utf8', errors='replace') as log:
            assert any(one_behind in line and "the lock of a P-384 quorum alone, before the cut: kept until then" in line for line in log)
        assert_equal(self.scheme(last, one_behind), None)

        self.log.info("The last member passes its cut and has the locks; nobody was scored")
        self.bump_mocktime(1)
        self.wait_until(lambda: self.bls_locks(last) == "retired", timeout=20)
        self.wait_until(lambda: self.bump_mocktime(1) or self.scheme(last, one_behind) == 'p384tvrf', timeout=30)
        self.wait_until(lambda: self.bump_mocktime(1) or all(n.getrawtransaction(in_between, True)['instantlock'] for n in self.nodes), timeout=60)
        assert_equal(self.scored(members, log_from), [])


if __name__ == '__main__':
    LLMQP384HandoverMembersTest().main()
