#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A BLS lock of the newest quorum cycle at a tip of the exclusive stage
(see feature_llmq_p384_handover.py for the rules).

The quorum of an InstantSend lock is selected from the tip, or from the last block of the lock's
cycle when a newer cycle has begun. A BLS quorum type has no quorums at a block of the exclusive
stage, so for a lock of the cycle that is still the newest at the switch both of those blocks
are without the quorum that signed. Until its cut a node still takes such locks, and verifies
them from the last block before the stage.

Here the quorums of the cycle that begins 23 blocks below E sign, as on a network whose cycle is
longer than the handover. (In the other handover tests every BLS lock is of the cycle before,
whose last block is below E.)
"""

from feature_llmq_p384_handover import ACTIVATION_HEIGHT, SPORK_OFF, LLMQP384HandoverTest
from test_framework.messages import msg_generic
from test_framework.util import assert_equal, softfork_active

CYCLE = 24
# the cycle whose quorums mine_cycle_quorum builds after the activation, and the tip it ends at
CYCLE_HEIGHT = 288
BUILT_AT = CYCLE_HEIGHT + 20
E = BUILT_AT + 3
PERIOD = 6
NAMING = E - PERIOD - 1


class LLMQP384HandoverCycleTest(LLMQP384HandoverTest):
    def set_test_params(self):
        # node 0 has the wallet, nodes 1-3 are plain nodes, nodes 4-7 are masternodes
        self.set_dash_test_params(8, 4)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            args.append("-vbparams=v24:0:999999999999:200:10:8:6:5:0")
            args.append(f"-p384tvrfdelays=8:16:{E - ACTIVATION_HEIGHT}:{PERIOD}:0:0")

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def run_test(self):
        node = self.nodes[0]
        late = self.nodes[3]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()
        assert_equal(node.getblockcount(), BUILT_AT)
        assert NAMING < BUILT_AT < E - 1
        cycle_hash = bytes.fromhex(node.getblockhash(CYCLE_HEIGHT))[::-1]

        self.log.info("Two blocks below the last one before the exclusive stage, a node is cut off and ChainLocks go off")
        self.isolate(3)
        connected = [n for n in self.nodes if n is not late]
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF, connected)
        assert_equal([self.bls_locks(n) for n in connected], ["handover"] * len(connected))

        self.log.info("The quorums of the newest cycle lock two transactions, and the P-384 quorum locks them too")
        both_signed, late_signed = [node.sendtoaddress(node.getnewaddress(), 1) for _ in range(2)]
        self.wait_for_instantlock(both_signed, late_signed, nodes=connected, timeout=120)
        self.wait_for_p384_locks([both_signed, late_signed], connected, timeout=120)
        both = self.lock_bytes(node, both_signed)
        late_bls = self.bls_lock_of(self.lock_bytes(node, late_signed))
        for lock in (both, late_bls):
            # the cycle of the BLS quorum that signed is the newest one
            assert_equal(lock[-128:-96], cycle_hash)
        assert_equal(self.scheme(late, both_signed), None)

        self.log.info("The chain goes into the exclusive stage; the node that was cut off follows, and is before its cut")
        first = node.getblockcount() + 1
        self.to_height(E + 6, connected)
        assert_equal([self.bls_locks(n) for n in connected], ["handover"] * len(connected))
        for height in range(first, E + 7):
            assert_equal(late.submitblock(node.getblock(node.getblockhash(height), 0)), None)
        assert_equal(late.getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage'], 'exclusive')
        assert_equal((late.getblockcount(), self.bls_locks(late)), (E + 6, "handover"))
        # a newer cycle has begun, and the last block of the lock's cycle is in the exclusive stage
        assert CYCLE_HEIGHT + CYCLE - 1 >= E and late.getblockcount() > CYCLE_HEIGHT + CYCLE

        self.log.info("It takes a lock with both signatures and a BLS lock that comes late, and its peer stays connected")
        peer = self.offer(late, both_signed, both)
        self.wait_until(lambda: self.scheme(late, both_signed) == 'p384tvrf', timeout=30)
        assert_equal(self.lock_bytes(late, both_signed), both)
        assert self.reported_locked(late, both_signed)
        assert_equal(late.sendrawtransaction(node.getrawtransaction(late_signed)), late_signed)
        peer.send_message(msg_generic(b"isdlock", late_bls))
        self.wait_until(lambda: self.scheme(late, late_signed) == 'bls', timeout=30)
        assert not self.reported_locked(late, late_signed)
        assert_equal(late.testmempoolaccept([self.conflicting(late_signed)])[0]['allowed'], False)
        peer.sync_with_ping()
        assert peer.is_connected


if __name__ == '__main__':
    LLMQP384HandoverCycleTest().main()
