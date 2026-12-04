#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""No masternode with a P-384 operator key loses a connection at the start of the exclusive stage.

From the first block of that stage a peer is a masternode only by the proof of its P-384 operator
key, and a connection that carries only the BLS proof is closed. A masternode sends the proof when
it connects and once more at the next tip. That is too few when the key that the masternode runs
with is replaced in the list and registered again after the proofs for it were sent, and when a
peer was more than a block behind both times. So the proof is owed again whenever the registered
key of the masternode itself changes, and is sent a last time when a switch check names the
height at which the stage starts. A DKG of a P-384 quorum that runs across that height is then
not disturbed: no connection is closed and every member is valid.
"""

from contextlib import ExitStack

from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal

ACTIVATION_HEIGHT = 300
DKG_DELAY = 10
SIGNING_DELAY = 20
SHADOW_HEIGHT = ACTIVATION_HEIGHT + SIGNING_DELAY
EXCLUSIVE_DELAY = 90
EXCLUSIVE_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
CYCLE = 24
# the stage starts in the fourth phase of a DKG
assert EXCLUSIVE_HEIGHT % CYCLE == 6
LLMQ_P384_CHAINLOCKS = 120
P384_NAME = "llmq_p384_chainlocks"
DROPPED = "proved itself with its BLS key only"
# message header, ProRegTx hash and ECDSA signature
MNAUTHP384_SIZE = 24 + 32 + 96


class LLMQP384MNAuthTest(DashTestFramework):
    def set_test_params(self):
        self.set_dash_test_params(6, 5)
        self.set_dash_llmq_test_params(5, 3)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            args.append("-vbparams=v24:0:999999999999:200:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:1:0:0")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def masternode_peers(self, mn):
        """The masternodes that `mn` is connected to, and whether it has the P-384 proof of each."""
        peers = {}
        for peer in mn.get_node(self).getpeerinfo():
            if 'verified_proregtx_hash' in peer:
                peers[peer['verified_proregtx_hash']] = peers.get(peer['verified_proregtx_hash'], False) or 'verified_p384_pubkey_hash' in peer
        return peers

    def proofs_sent(self, mn):
        """Bytes of P-384 proofs that `mn` has sent, by connection to another masternode."""
        return {peer['id']: peer['bytessent_per_msg'].get('mnauthp384', 0)
                for peer in mn.get_node(self).getpeerinfo() if 'verified_proregtx_hash' in peer}

    def has_proof(self, holder, of):
        return self.masternode_peers(holder).get(of.proTxHash, False)

    def mine(self, count, nodes=None):
        nodes = self.nodes if nodes is None else nodes
        for _ in range(count):
            self.bump_mocktime(1, nodes=nodes)
            self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(nodes))

    def dkgs(self, enabled):
        self.nodes[0].sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0 if enabled else 4070908800)
        self.wait_for_sporks_same()

    def mine_unlocked(self):
        # without an InstantSend lock a transaction is mined once it is ten minutes old
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], 1)

    def run_test(self):
        node = self.nodes[0]
        mns = self.mninfo
        rotated = mns[0]
        self.dkgs(True)
        fee_addresses = [node.getnewaddress() for _ in range(2)]
        for address in fee_addresses:
            node.sendtoaddress(address, 1)

        self.log.info("A quorum connects the masternodes to each other, which prove themselves with their BLS keys")
        self.mine_quorum()
        self.wait_until(lambda: all(len(self.masternode_peers(mn)) == len(mns) - 1 for mn in mns))
        # no DKG until the one that crosses the start of the exclusive stage
        self.dkgs(False)
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()

        self.log.info("A masternode is cut off before the shadow stage and comes back behind: it misses both proofs of its peer")
        late, peer = mns[-1], mns[1]
        late_node = late.get_node(self)
        others = [n for n in self.nodes if n is not late_node]
        self.mine(SHADOW_HEIGHT - 3 - node.getblockcount())
        late_node.setnetworkactive(False)
        self.wait_until(lambda: late_node.getconnectioncount() == 0)
        self.wait_until(lambda: all(late.proTxHash not in self.masternode_peers(mn) for mn in mns if mn is not late))
        # The others go on under a clock that the node does not share yet: their blocks are too
        # far in its future, so it stays where it is while it is connected again
        for _ in range(3):
            self.bump_mocktime(60 * 60, nodes=others)
        self.mine(5, nodes=others)
        assert_equal(node.getblockcount(), SHADOW_HEIGHT + 2)
        for mn in mns[:-1]:
            self.wait_until(lambda: all(self.has_proof(mn, of) for of in mns[:-1] if of is not mn))
        late_node.setnetworkactive(True)
        self.connect_nodes(late.nodeIdx, peer.nodeIdx)
        self.wait_until(lambda: peer.proTxHash in self.masternode_peers(late))

        def proofs_received():
            return sum(p['bytesrecv_per_msg'].get('mnauthp384', 0) for p in late_node.getpeerinfo()
                       if p.get('verified_proregtx_hash') == peer.proTxHash)
        # the proof that comes with the connection, and the one at the peer's next tip
        self.wait_until(lambda: proofs_received() == MNAUTHP384_SIZE)
        self.mine(1, nodes=others)
        self.wait_until(lambda: proofs_received() == 2 * MNAUTHP384_SIZE)
        assert_equal(late_node.getblockcount(), SHADOW_HEIGHT - 3)
        assert not self.has_proof(late, peer)
        # its clock catches up, and it follows the chain: the two proofs are spent, and it has neither
        late_node.setmocktime(self.mocktime)
        self.mine(2)
        assert_equal(late_node.getblockcount(), node.getblockcount())
        assert_equal(proofs_received(), 2 * MNAUTHP384_SIZE)
        assert not self.has_proof(late, peer)
        self.wait_until(lambda: self.has_proof(peer, late))
        # (it sends its own two proofs at its first two tips of the stage)
        while sum(self.proofs_sent(late).values()) < 2 * MNAUTHP384_SIZE:
            self.mine(1)

        self.log.info("The key of one masternode is replaced and registered again: it proves itself anew")
        other_key = node.p384('generate')
        node.protx('update_p384_key', rotated.proTxHash, other_key['secret'], rotated.keyOperatorP384, fee_addresses.pop())
        self.mine_unlocked()
        for mn in mns[1:-1]:
            # the proof by the key that is no longer registered is dropped
            self.wait_until(lambda: not self.has_proof(mn, rotated))
        node.protx('update_p384_key', rotated.proTxHash, rotated.keyOperatorP384, other_key['secret'], fee_addresses.pop())
        self.mine_unlocked()
        assert_equal(node.protx('info', rotated.proTxHash)['state']['pubKeyOperatorP384'],
                     node.p384('fromsecret', rotated.keyOperatorP384)['public'])
        self.mine(1)
        for mn in mns[1:-1]:
            self.wait_until(lambda: self.has_proof(mn, rotated))

        self.log.info("A DKG runs across the first block of the exclusive stage: no connection is closed and every member is valid")
        self.mine(EXCLUSIVE_HEIGHT - 6 - 10 - node.getblockcount())
        self.dkgs(True)
        sent_before = {mn.proTxHash: self.proofs_sent(mn) for mn in mns}
        with ExitStack() as logs:
            for mn in mns:
                logs.enter_context(mn.get_node(self).assert_debug_log([], unexpected_msgs=[DROPPED]))
            quorum_hash = self.mine_quorum(llmq_type_name=P384_NAME, llmq_type=LLMQ_P384_CHAINLOCKS)
        # the masternode that had missed both proofs of its peer got the one that is sent when the
        # height is named, on the connection it had
        assert_equal(proofs_received(), 3 * MNAUTHP384_SIZE)
        assert_equal(node.getblockheader(quorum_hash)['height'], EXCLUSIVE_HEIGHT - 6)
        assert node.getblockcount() > EXCLUSIVE_HEIGHT
        assert_equal(node.getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage'], 'exclusive')
        for mn in mns:
            assert_equal(self.masternode_peers(mn), {of.proTxHash: True for of in mns if of is not mn})
            # On every connection that it had before, each masternode sent the proof once more when
            # the height was named, for a peer that was behind the two times before. (Connections
            # that a DKG makes carry what a new connection carries.)
            sent = self.proofs_sent(mn)
            kept = [peer for peer in sent if peer in sent_before[mn.proTxHash]]
            assert kept
            assert_equal([sent[peer] - sent_before[mn.proTxHash][peer] for peer in kept], [MNAUTHP384_SIZE] * len(kept))
        members = node.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)['members']
        assert_equal(len(members), len(mns))
        assert all(m['valid'] for m in members)
        for mn in mns:
            assert_equal(node.protx('info', mn.proTxHash)['state']['PoSePenalty'], 0)


if __name__ == '__main__':
    LLMQP384MNAuthTest().main()
