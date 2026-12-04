#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Operation of the p384tvrf deployment when nodes restart, go offline, reorganise or join late.

- a reorganisation below the activation height and back above it;
- a quorum member that restarts keeps its secret share, also in the middle of a signing session;
- a member that lost its share gets it back from the other members;
- ChainLocks with exactly a threshold of members online, none with one fewer, and again when it returns;
- a reorganisation across the start of the exclusive stage;
- a node that syncs from nothing after the exclusive stage began.
"""

import shutil

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, softfork_active
from test_framework import p384

ACTIVATION_HEIGHT = 300
DKG_DELAY = 20
SIGNING_DELAY = 68
EXCLUSIVE_DELAY = 100
SHADOW_HEIGHT = ACTIVATION_HEIGHT + SIGNING_DELAY
EXCLUSIVE_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
LLMQ_P384_CHAINLOCKS = 120
SPORK_OFF = 4070908800


class LLMQP384OperationTest(DashTestFramework):
    def set_test_params(self):
        # node 0 mines, node 1 is a plain node, nodes 2-6 are masternodes
        self.set_dash_test_params(7, 5)
        self.set_dash_llmq_test_params(5, 3)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            # the exclusive stage starts only on a chain where v24 is active
            args.append("-vbparams=v24:0:999999999999:200:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:1:0:0")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()

        self.test_reorg_across_activation()

        self.generate(node, ACTIVATION_HEIGHT + DKG_DELAY - node.getblockcount())
        self.mine_until_mns_confirmed_for_next_dkg()
        self.quorum_hash = self.mine_quorum(llmq_type_name="llmq_p384_chainlocks", llmq_type=LLMQ_P384_CHAINLOCKS)
        self.shares = {mn.proTxHash: self.secret_share(mn) for mn in self.mninfo}
        assert all(share is not None for share in self.shares.values())

        self.test_restart_keeps_share()
        self.test_restart_during_signing()
        self.test_lost_share_is_recovered()
        self.test_threshold_boundary()
        self.test_reorg_across_exclusive()
        self.test_fresh_node()

    # ---- helpers ----

    def stage(self, node):
        return node.getdeploymentinfo()['deployments']['p384tvrf'].get('stages', {}).get('stage', 'inactive')

    def secret_share(self, mn):
        return mn.get_node(self).quorum('info', LLMQ_P384_CHAINLOCKS, self.quorum_hash, True).get('secretKeyShare')

    def p384_chainlock_height(self, node):
        return node.getbestchainlock().get('p384', {}).get('height', -1) if node.getblockcount() else -1

    def bump(self, seconds):
        self.bump_mocktime(seconds, nodes=[n for n in self.nodes if n.running])

    def wait_for_p384_chainlock(self, height, nodes=None, timeout=60):
        def check():
            self.bump(1)
            return all(self.p384_chainlock_height(n) >= height for n in nodes or self.nodes)
        self.wait_until(check, timeout=timeout, sleep=0.5)

    def mine_without_dkg(self, count, sync_fun=None):
        node = self.nodes[0]
        if node.spork('show')["SPORK_17_QUORUM_DKG_ENABLED"] != SPORK_OFF:
            node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
            self.wait_for_sporks_same()
        for _ in range(count):
            self.bump(1)
            self.generate(node, 1, sync_fun=sync_fun)

    def stop_masternode(self, mn):
        self.stop_node(mn.nodeIdx)

    def start_stopped_masternode(self, mn):
        self.start_masternode(mn)
        # not DashTestFramework.connect_nodes, which talks to every masternode, stopped or not
        BitcoinTestFramework.connect_nodes(self, mn.nodeIdx, 0)

    def online_nodes(self, stopped):
        return [n for i, n in enumerate(self.nodes) if i not in [mn.nodeIdx for mn in stopped]]

    # ---- tests ----

    def test_reorg_across_activation(self):
        node = self.nodes[0]
        self.log.info("A reorganisation to below the activation height takes the registered keys away, and they return")
        assert softfork_active(node, 'p384tvrf')
        height = node.getblockcount()
        assert all('pubKeyOperatorP384' in node.protx('info', mn.proTxHash)['state'] for mn in self.mninfo)
        old_tip = node.getbestblockhash()
        fork_hash = node.getblockhash(ACTIVATION_HEIGHT - 3)
        for n in self.nodes:
            n.invalidateblock(fork_hash)
        for n in self.nodes:
            assert_equal(n.getblockcount(), ACTIVATION_HEIGHT - 4)
            assert not softfork_active(n, 'p384tvrf')
            assert_equal(self.stage(n), 'inactive')
            assert all('pubKeyOperatorP384' not in n.protx('info', mn.proTxHash)['state'] for mn in self.mninfo)

        # mining goes on, through the activation again and past the old tip
        self.bump_mocktime(1)
        self.generate(node, height + 2 - node.getblockcount())
        assert softfork_active(node, 'p384tvrf')
        assert node.getbestblockhash() != old_tip
        missing = [mn for mn in self.mninfo if 'pubKeyOperatorP384' not in node.protx('info', mn.proTxHash)['state']]
        self.log.info(f"{len(self.mninfo) - len(missing)} registrations were mined again from the mempool")
        if missing:
            self.register_p384_keys(missing)
        for n in self.nodes:
            assert_equal(self.stage(n), 'keys')
            for mn in self.mninfo:
                assert_equal(n.protx('info', mn.proTxHash)['state']['pubKeyOperatorP384'],
                             node.p384('fromsecret', mn.keyOperatorP384)['public'])

    def test_restart_keeps_share(self):
        self.log.info("A member that restarts still holds its secret share")
        mn = self.mninfo[0]
        self.restart_masternodes(mns=[mn])
        assert_equal(self.secret_share(mn), self.shares[mn.proTxHash])
        info = mn.get_node(self).quorum('info', LLMQ_P384_CHAINLOCKS, self.quorum_hash)
        [member] = [m for m in info['members'] if m['proTxHash'] == mn.proTxHash]
        share_point = p384.point_mul(int(self.shares[mn.proTxHash], 16), p384.G)
        assert_equal(p384.point_to_bytes(share_point).hex(), member['pubKeyShare'])

    def test_restart_during_signing(self):
        self.log.info("A member that restarts in the middle of a signing session completes it afterwards")
        request_id = "%064x" % 0x3841
        msg_hash = "%064x" % 0x3842
        restarted = self.mninfo[0]
        early = self.mninfo[1:self.llmq_threshold]
        for mn in early:
            assert mn.get_node(self).quorum("sign", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, self.quorum_hash)
        self.restart_masternodes(mns=[restarted])
        signers = early + [restarted]
        for mn in signers:
            assert not mn.get_node(self).quorum("hasrecsig", LLMQ_P384_CHAINLOCKS, request_id, msg_hash)
        # a new block makes the members connect to the restarted one again; a share made before that
        # has nobody to be announced to (the same holds for a BLS quorum)
        self.bump_mocktime(1)
        self.generate(self.nodes[0], 1)
        self.wait_for_mnauth(restarted.get_node(self), 2)
        # With a connection to two members each, those two can be the members that have not signed,
        # and the share would reach nobody who can use it: one of the early signers has to be a peer
        restarted_node = restarted.get_node(self)

        def signer_is_a_peer():
            return any(peer.get('verified_proregtx_hash') == early[0].proTxHash for peer in restarted_node.getpeerinfo())
        if not signer_is_a_peer():
            # (not connect_nodes: of two connections between masternodes one is closed again)
            restarted_node.addnode(f"127.0.0.1:{early[0].nodePort}", "onetry")
        self.wait_until(signer_is_a_peer)
        assert restarted_node.quorum("sign", LLMQ_P384_CHAINLOCKS, request_id, msg_hash, self.quorum_hash)

        def recovered():
            self.bump_mocktime(2)
            return all(mn.get_node(self).quorum("hasrecsig", LLMQ_P384_CHAINLOCKS, request_id, msg_hash) for mn in signers)
        self.wait_until(recovered, timeout=60, sleep=0.5)
        outputs = {mn.get_node(self).quorum("getrecsig", LLMQ_P384_CHAINLOCKS, request_id, msg_hash)['vrfOutput'] for mn in signers}
        assert_equal(len(outputs), 1)

    def test_lost_share_is_recovered(self):
        self.log.info("A member that lost its secret share gets it back from the other members")
        mn = self.mninfo[0]
        height = self.nodes[0].getblockcount()
        self.restart_masternodes(mns=[mn], extra_args=['-reindex', '-llmq-data-recovery=0'], wait_block_count=height)
        self.connect_nodes(mn.nodeIdx, 0)
        self.sync_blocks()
        assert self.secret_share(mn) is None
        # what the chain holds is still there: the public shares come from the commitment
        assert self.test_mn_quorum_data(mn, LLMQ_P384_CHAINLOCKS, self.quorum_hash, test_secret=False)

        self.restart_masternodes(mns=[mn], extra_args=['-llmq-data-recovery=1'])
        self.connect_nodes(mn.nodeIdx, 0)
        self.sync_blocks()
        self.generate(self.nodes[0], 1)
        self.bump_mocktime(self.quorum_data_thread_request_timeout_seconds + 1)
        self.wait_for_quorum_data([mn], LLMQ_P384_CHAINLOCKS, self.quorum_hash, True, True, recover=True, timeout=120)
        assert_equal(self.secret_share(mn), self.shares[mn.proTxHash])

    def test_threshold_boundary(self):
        node = self.nodes[0]
        self.log.info("In the shadow stage every block gets a P-384 ChainLock")
        self.mine_without_dkg(SHADOW_HEIGHT + 1 - node.getblockcount())
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.wait_for_p384_chainlock(node.getblockcount())

        self.log.info("With exactly a threshold of members online it still does, the recovered member among them")
        offline = self.mninfo[self.llmq_threshold:]
        for mn in offline:
            self.stop_masternode(mn)
        online = self.online_nodes(offline)
        self.mine_without_dkg(1, sync_fun=lambda: self.sync_blocks(online))
        self.wait_for_p384_chainlock(node.getblockcount(), nodes=online)

        self.log.info("With one fewer no P-384 ChainLock forms, and ChainLocks resume when the member is back")
        last = self.mninfo[self.llmq_threshold - 1]
        self.stop_masternode(last)
        online = self.online_nodes(offline + [last])
        locked_height = node.getblockcount()
        self.mine_without_dkg(1, sync_fun=lambda: self.sync_blocks(online))
        for _ in range(5):
            self.bump(2)
            assert not self.wait_until(lambda: self.p384_chainlock_height(node) > locked_height, timeout=1, do_assert=False)
        # A member signs for the tip as soon as it is up, before the other members have connected to
        # it, and a share made then is announced to nobody (as with BLS). A block makes them connect;
        # the block after it gets its ChainLock, which covers the blocks left without one.
        self.start_stopped_masternode(last)
        online = self.online_nodes(offline)
        self.sync_blocks(online)
        self.mine_without_dkg(1, sync_fun=lambda: self.sync_blocks(online))
        self.wait_for_mnauth(last.get_node(self), 2)
        self.mine_without_dkg(1, sync_fun=lambda: self.sync_blocks(online))
        self.wait_for_p384_chainlock(node.getblockcount(), nodes=online, timeout=90)

        for mn in offline:
            self.start_stopped_masternode(mn)
        self.sync_blocks()
        self.mine_without_dkg(1)
        for mn in offline:
            self.wait_for_mnauth(mn.get_node(self), 2)
        self.mine_without_dkg(1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.wait_for_p384_chainlock(node.getblockcount())

    def test_reorg_across_exclusive(self):
        node = self.nodes[0]
        self.log.info("A reorganisation across the start of the exclusive stage, with no ChainLock in the way")
        self.mine_without_dkg(EXCLUSIVE_HEIGHT - 5 - node.getblockcount())
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        self.wait_for_p384_chainlock(node.getblockcount())
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()
        self.mine_without_dkg(EXCLUSIVE_HEIGHT + 2 - node.getblockcount())
        self.sync_blocks()
        old_tip = node.getbestblockhash()
        for n in self.nodes:
            assert_equal(self.stage(n), 'exclusive')
            assert_equal(n.getbestchainlock()['deciding'], 'bls')

        fork_hash = node.getblockhash(EXCLUSIVE_HEIGHT - 3)
        for n in self.nodes:
            n.invalidateblock(fork_hash)
        for n in self.nodes:
            assert_equal(n.getblockcount(), EXCLUSIVE_HEIGHT - 4)
            assert_equal(self.stage(n), 'shadow')
        self.mine_without_dkg(8)
        self.sync_blocks()
        assert node.getbestblockhash() != old_tip
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT + 4)
        for n in self.nodes:
            assert_equal(self.stage(n), 'exclusive')

        self.log.info("ChainLocks back on: the P-384 quorum locks the new chain, and its ChainLock decides")
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_without_dkg(1)
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=30)
        for n in self.nodes:
            best = n.getbestchainlock()
            assert_equal(best['deciding'], 'p384tvrf')
            assert_equal(best['p384']['blockhash'], tip)
            # no BLS ChainLock exists for the exclusive stage (turning ChainLocks off made the nodes
            # forget the older ones, and the coinbases mined meanwhile carry none)
            assert best.get('height', -1) < EXCLUSIVE_HEIGHT

    def test_fresh_node(self):
        node = self.nodes[0]
        fresh = self.nodes[1]
        self.log.info("A node that starts from nothing syncs through every stage and agrees on the ChainLock")
        self.mine_without_dkg(14)
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=30)
        self.stop_node(1)
        for name in ('blocks', 'chainstate', 'evodb', 'llmq', 'indexes'):
            shutil.rmtree(fresh.chain_path / name, ignore_errors=True)
        self.start_node(1)
        assert_equal(fresh.getblockcount(), 0)
        self.connect_nodes(1, 0)
        self.sync_blocks([node, fresh], timeout=120)
        force_finish_mnsync(fresh)
        assert_equal(fresh.getbestblockhash(), tip)
        assert_equal(self.stage(fresh), 'exclusive')
        assert_equal(fresh.quorum('list'), node.quorum('list'))
        fresh_info = fresh.quorum('info', LLMQ_P384_CHAINLOCKS, self.quorum_hash)
        node_info = node.quorum('info', LLMQ_P384_CHAINLOCKS, self.quorum_hash)
        assert_equal(fresh_info['quorumPublicKey'], node_info['quorumPublicKey'])

        # ChainLocks in the coinbases of blocks connected during the initial sync are not looked at
        # (as with BLS); the node gets the current one from its peer
        def caught_up():
            self.bump_mocktime(1)
            try:
                best = fresh.getbestchainlock()
            except JSONRPCException:
                return False
            return best.get('deciding') == 'p384tvrf' and best['p384']['blockhash'] == tip
        self.wait_until(caught_up, timeout=60, sleep=0.5)
        assert fresh.getblock(tip)['chainlock']

        self.mine_without_dkg(1)
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=30)
        assert_equal(fresh.getbestchainlock()['p384']['vrfoutput'], node.getbestchainlock()['p384']['vrfoutput'])
        # a BLS ChainLock it knows can only be one from before the exclusive stage, read from a coinbase
        assert fresh.getbestchainlock().get('height', -1) < EXCLUSIVE_HEIGHT


if __name__ == '__main__':
    LLMQP384OperationTest().main()
