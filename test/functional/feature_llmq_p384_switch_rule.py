#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The whole rule for the start of the exclusive stage of p384tvrf, with its quorum condition.

A check passes when v24 is active, enough valid masternodes hold a P-384 operator key and
every P-384 quorum type could sign now: a rotated type has a quorum of the newest finished
DKG cycle at every index, and another type has its full number of quorums, one of them of
the newest finished cycle and none much older.

Here every masternode holds a key and v24 is active from the start, so each check is decided
by the quorums alone: none, one cycle of them, two cycles (a pass), a cycle without a DKG
before the confirming check (the pass is withdrawn), quorums too far apart, and at last two
passes in a row.

Last, two histories with different decisions at one height: on one the confirming check passes,
on the other its block registers a masternode without a key and the check fails, so that BLS
ChainLocks go on deciding there. A node on the first history takes the BLS ChainLock of the
second one's tip, verified with the quorums of that block's own chain, and follows it.
"""

import time

from test_framework.messages import CInv, hash256, msg_clsig, msg_inv
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

MSG_CLSIG = 29

V24_HEIGHT = 200
ACTIVATION_HEIGHT = 260
DKG_DELAY = 8
SIGNING_DELAY = 16
EXCLUSIVE_DELAY = 49
# one check per DKG cycle, two blocks after the end of its mining window
CYCLE = 24
PERIOD = CYCLE
FIRST_CHECK = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY - PERIOD - 1
assert FIRST_CHECK % CYCLE == 20
NONE = "0/2 (none from the newest cycle)"
STALE = " (none from the newest cycle)"


class LLMQP384SwitchRuleTest(DashTestFramework):
    def set_test_params(self):
        # four masternodes for the rotated quorums, and two Evo nodes for the Platform ones
        self.set_dash_test_params(5, 4, evo_count=2)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0")
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:{PERIOD}:100:1")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def stages(self):
        # (bls_instantsend_locks is where the node is, once it has been told of its tip)
        self.nodes[0].syncwithvalidationinterfacequeue()
        return self.nodes[0].getdeploymentinfo()['deployments']['p384tvrf']['stages']

    def lock_scheme(self, node, txid):
        [lock] = node.getislocks([txid])
        return None if lock == "None" else lock.get('scheme', 'bls')

    def test_locks_of_a_handover_that_is_withdrawn(self):
        """A height is named, so the P-384 quorums lock what the BLS quorums lock. Returns a
        transaction that holds both locks and is not mined."""
        node = self.nodes[0]
        self.log.info("  while the height is named a transaction is locked by both quorums")
        assert_equal(self.stages()['bls_instantsend_locks'], 'handover')
        held = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(held)

        def p384_locked_everywhere():
            self.bump_mocktime(1)
            return all(self.lock_scheme(n, held) == 'p384tvrf' for n in self.nodes)
        self.wait_until(p384_locked_everywhere, timeout=60)
        # the block of the check that fails does not mine it
        self.bump_mocktime(1)
        self.generateblock(node, node.getnewaddress(), [])
        return held

    def test_locks_after_a_withdrawn_handover(self, held):
        """The handover ended without a switch: the P-384 locks that were made stay and bind, and
        the BLS quorums lock alone again, with locks that are reported as before."""
        node = self.nodes[0]
        self.log.info("  after the withdrawal the P-384 lock of that transaction stays, and new transactions get the BLS lock alone")
        assert_equal(self.stages()['bls_instantsend_locks'], 'binding')
        spent = node.getrawtransaction(held, True)['vin'][0]
        double_spend = node.signrawtransactionwithwallet(node.createrawtransaction(
            [{'txid': spent['txid'], 'vout': spent['vout']}], {node.getnewaddress(): 0.5}))['hex']
        for n in self.nodes:
            assert_equal(self.lock_scheme(n, held), 'p384tvrf')
            assert n.getrawtransaction(held, True)['instantlock']
            assert_equal(n.testmempoolaccept([double_spend])[0]['allowed'], False)
        after = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(after)
        for _ in range(5):
            self.bump_mocktime(1)
            time.sleep(0.5)
        for n in self.nodes:
            assert_equal(self.lock_scheme(n, after), 'bls')
            assert n.getrawtransaction(after, True)['instantlock']
        self.bump_mocktime(1)
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(held, True)['confirmations'], 1)

    def dkgs(self, enabled):
        self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0 if enabled else 4070908800)
        self.wait_for_sporks_same()

    def mine_to(self, height):
        self.generate(self.nodes[0], height - self.nodes[0].getblockcount())

    def check(self, height, quorums, named, final=False, stage='shadow'):
        """What the check after block `height`, which is the tip, found and decided."""
        assert_equal(self.nodes[0].getblockcount(), height)
        assert_equal((height - FIRST_CHECK) % PERIOD, 0)
        stages = self.stages()
        rule = stages['exclusive_rule']
        self.log.info(f"  check after block {height}: {rule['quorums']}, names {stages.get('exclusive_height')}")
        assert_equal((rule['v24_active'], rule['valid_masternodes'], rule['masternodes_with_key']), (True, 6, 6))
        assert_equal(rule['quorums'], dict(zip(('llmq_p384_chainlocks', 'llmq_p384_instantsend', 'llmq_p384_platform'), quorums)))
        assert_equal(rule['would_pass'], all(q == "2/2" for q in quorums))
        assert_equal(stages.get('exclusive_height'), named)
        assert_equal(stages.get('exclusive_height_final', False), final)
        # the stage of the block that comes next
        assert_equal(stages['stage'], stage)

    def mine_cycle(self):
        """One DKG cycle of every quorum type, up to the check that follows its mining window."""
        self.mine_cycle_quorum()
        return self.nodes[0].getblockcount()

    def test_chainlock_across_an_unconnected_check(self, check_height):
        """Two blocks compete at a check height. A node that connected one of them takes the ChainLock
        of the block after the other one, whose check it has not made, and switches to that branch."""
        node, miner = self.nodes[0], self.nodes[1]
        self.log.info("A ChainLock of a block past a check block that this node never connected is taken")
        self.mine_to(check_height - 1)
        self.isolate_node(0)
        own = self.generate(node, 3, sync_fun=self.no_op)
        self.bump_mocktime(1, nodes=self.nodes[1:])
        locked = self.generate(miner, 2, sync_fun=lambda: self.sync_blocks(self.nodes[1:]))[-1]
        self.wait_for_chainlocked_block(miner, locked)
        best = miner.getbestchainlock()
        assert_equal((best['blockhash'], best['height']), (locked, check_height + 1))
        self.reconnect_isolated_node(0, 1)
        # The other branch has less work: node 0 learns its headers and stays where it is
        self.wait_until(lambda: any(tip['hash'] == locked for tip in node.getchaintips()))
        node.submitchainlock(locked, best['signature'], best['height'])
        self.wait_until(lambda: node.getbestblockhash() == locked)
        assert own[0] != node.getblockhash(check_height)
        for i in range(2, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        # nothing was named before the check, and the check on this branch names nothing either
        stages = self.stages()
        assert_equal(stages['stage'], 'shadow')
        assert 'exclusive_height' not in stages

    def run_test(self):
        node = self.nodes[0]
        self.dkgs(False)
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        self.activate_by_name('v24', V24_HEIGHT)
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        # for the masternode that the second history registers
        self.collateral_address = node.getnewaddress()
        node.sendtoaddress(self.collateral_address, 1010)

        self.log.info("Every masternode holds a key and v24 is active: a check without P-384 quorums fails")
        self.mine_to(FIRST_CHECK)
        assert_equal(self.stages()['exclusive_rule']['needs_quorums'], True)
        self.check(FIRST_CHECK, (NONE, NONE, NONE), None)

        self.log.info("One cycle of quorums fills the rotated type and half of the others: the check fails")
        self.dkgs(True)
        first = self.mine_cycle()
        self.check(first, ("1/2", "2/2", "1/2"), None)

        self.log.info("A second cycle fills them all: the check passes and names a height")
        second = self.mine_cycle()
        assert_equal(second, first + CYCLE)
        named = second + 1 + PERIOD
        self.check(second, ("2/2", "2/2", "2/2"), named)

        self.log.info("The next cycle has no DKG: the confirming check fails and the height is withdrawn")
        self.dkgs(False)
        self.mine_to(second + PERIOD - 1)
        held = self.test_locks_of_a_handover_that_is_withdrawn()
        self.check(second + PERIOD, ("2/2" + STALE, "0/2" + STALE, "2/2" + STALE), None)
        self.test_locks_after_a_withdrawn_handover(held)
        self.mine_to(named + 1)
        assert_equal(self.stages()['stage'], 'shadow')

        self.test_chainlock_across_an_unconnected_check(second + 2 * PERIOD)

        self.log.info("Without DKGs the quorums of before grow too old to count, one cycle after the other")
        self.mine_to(second + 3 * PERIOD)
        self.check(second + 3 * PERIOD, ("1/2" + STALE, "0/2" + STALE, "1/2" + STALE), None)
        self.dkgs(True)
        third = self.mine_cycle()
        assert_equal(third, second + 4 * CYCLE)
        # the two newest quorums of a type are of this cycle and of one that is four cycles back
        self.check(third, ("1/2", "2/2", "1/2"), None)

        self.log.info("Two cycles of quorums in a row: one check names the height and the next makes it final")
        fourth = self.mine_cycle()
        named = fourth + 1 + PERIOD
        self.check(fourth, ("2/2", "2/2", "2/2"), named)
        # no ChainLock is to hold the confirming block: the last scenario replaces it
        self.chainlocks(False)
        fifth = self.mine_cycle()
        assert_equal(fifth, named - 1)
        self.check(fifth, ("2/2", "2/2", "2/2"), named, final=True, stage='exclusive')
        confirming_block = node.getbestblockhash()
        self.generate(node, 1)
        stages = self.stages()
        assert_equal((stages['stage'], stages['exclusive_height'], stages['exclusive_height_final']), ('exclusive', named, True))
        assert 'next_check_after_height' not in stages['exclusive_rule']
        quorum_types = node.quorum('list')
        assert all(name.startswith('llmq_p384_') for name in quorum_types), quorum_types
        assert_equal(sorted(quorum_types), ['llmq_p384_chainlocks', 'llmq_p384_instantsend', 'llmq_p384_platform'])

        self.test_two_histories(confirming_block, named)

    def chainlocks(self, enabled):
        self.nodes[0].sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0 if enabled else 4070908800)
        self.wait_for_sporks_same()

    def test_two_histories(self, switched_block, named):
        """`switched_block` is the block whose check confirmed the exclusive stage from height
        `named`. A second history replaces it with a block that registers a masternode without a
        P-384 key: its check fails, the stage does not start there, and BLS ChainLocks decide."""
        node, other = self.nodes[0], self.nodes[1]
        self.log.info("Two histories decide differently at one height; a ChainLock of one reaches a node on the other")
        for n in self.nodes:
            n.invalidateblock(switched_block)
        self.sync_blocks()
        registration = node.protx('register_fund', node.getnewaddress(), ['127.0.0.1:40999'], node.getnewaddress(),
                                  node.bls('generate')['public'], node.getnewaddress(), 0, node.getnewaddress(),
                                  self.collateral_address, False)
        registration_txid = other.sendrawtransaction(registration)
        self.sync_mempools()
        # without an InstantSend lock a transaction is mined once it is ten minutes old
        self.bump_mocktime(10 * 60 + 1)
        unswitched_block = self.generate(other, 1)[0]
        assert registration_txid in other.getblock(unswitched_block)['tx']
        stages = self.stages()
        assert_equal(stages['stage'], 'shadow')
        assert 'exclusive_height' not in stages
        assert_equal((stages['exclusive_rule']['valid_masternodes'], stages['exclusive_rule']['masternodes_with_key']), (7, 6))
        unswitched_tip = self.generate(other, 9)[-1]
        assert_equal(other.getblockcount(), named + 8)
        self.chainlocks(True)
        self.wait_for_chainlocked_block(other, unswitched_tip)
        chainlock = other.getbestchainlock()
        # ("deciding" is reported once the node knows a P-384 ChainLock as well)
        assert_equal((chainlock['blockhash'], chainlock['height'], chainlock.get('deciding', 'bls')), (unswitched_tip, named + 8, 'bls'))

        # Node 0 starts again cut off, so that it holds no ChainLock of this history, goes back
        # to the history that switched and extends it past the other
        self.restart_node(0, extra_args=node.extra_args + ["-networkactive=0"])
        node.invalidateblock(unswitched_block)
        node.reconsiderblock(switched_block)
        node.prioritisetransaction(registration_txid, -100000000)
        self.generate(node, 14, sync_fun=self.no_op)
        node.reconsiderblock(unswitched_block)
        stages = self.stages()
        assert_equal((stages['stage'], stages['exclusive_height'], node.getblockcount()), ('exclusive', named, named + 14))
        assert any(tip['hash'] == unswitched_tip and tip['status'] != 'active' for tip in node.getchaintips())

        # The other history's BLS ChainLock, eight blocks past the height at which this node's
        # history retired its BLS quorums, comes from a peer
        node.setnetworkactive(True)
        peer = node.add_p2p_connection(P2PInterface())
        chainlock_hash = int.from_bytes(hash256(bytes.fromhex(chainlock['hex'])), 'little')
        with node.assert_debug_log(["processed new CLSIG"], unexpected_msgs=["Misbehaving", "invalid CLSIG"], timeout=20):
            peer.send_message(msg_inv([CInv(MSG_CLSIG, chainlock_hash)]))
            peer.wait_for_getdata([chainlock_hash])
            peer.send_message(msg_clsig(chainlock['height'], int(chainlock['blockhash'], 16), bytes.fromhex(chainlock['signature'])))
            peer.sync_with_ping()
        assert peer.is_connected
        self.wait_until(lambda: node.getbestblockhash() == unswitched_tip, timeout=30)
        best = node.getbestchainlock()
        assert_equal((best['blockhash'], best.get('deciding', 'bls')), (unswitched_tip, 'bls'))
        assert_equal(self.stages()['stage'], 'shadow')
        node.disconnect_p2ps()
        for i in range(1, self.num_nodes):
            self.connect_nodes(0, i)
        self.sync_blocks()


if __name__ == '__main__':
    LLMQP384SwitchRuleTest().main()
