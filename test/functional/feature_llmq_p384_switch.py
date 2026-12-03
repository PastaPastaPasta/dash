#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The start of the exclusive stage of p384tvrf, and who may act for a masternode after it.

The exclusive stage does not start at a height. The chain is checked every `period` blocks
for the share of valid masternodes that hold a registered P-384 operator key, and the stage
starts `period` blocks after the first check that passes.

From that stage on a BLS operator signature authorises nothing: a service update or a
revocation needs the masternode's P-384 operator key, and a P-384 key is set by the key it
replaces or by the owner. Each action is tried here with the BLS key, which stands in for
somebody who can forge BLS signatures, and is refused; the same action with the P-384 key
works.
"""

from test_framework.messages import tx_from_hex
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_HEIGHT = 300
DKG_DELAY = 10
SIGNING_DELAY = 20
EXCLUSIVE_DELAY = 44
PERIOD = 12
KEY_PERCENT = 80
EARLIEST_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
# The chain is checked after these blocks
FIRST_CHECK = EARLIEST_HEIGHT - PERIOD - 1
CHECKS = [FIRST_CHECK + i * PERIOD for i in range(4)]
# The third check is the first with enough keys
EXCLUSIVE_HEIGHT = CHECKS[2] + 1 + PERIOD


class LLMQP384SwitchTest(DashTestFramework):
    def set_test_params(self):
        self.set_dash_test_params(6, 5)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            # the rule asks for keys only: this test forms no quorums
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:{PERIOD}:{KEY_PERCENT}:0")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def stages(self, node=None):
        return (node or self.nodes[0]).getdeploymentinfo()['deployments']['p384tvrf']['stages']

    def state(self, mn):
        return self.nodes[0].protx('info', mn.proTxHash)['state']

    def sync_connected(self):
        self.sync_blocks([n for i, n in enumerate(self.nodes) if i not in self.left_behind])

    def mine_to(self, height):
        node = self.nodes[0]
        self.generate(node, height - node.getblockcount(), sync_fun=self.sync_connected)

    def mine_unlocked(self):
        """Mines the provider transactions in the mempool: without an InstantSend lock a
        transaction is taken once it is ten minutes old."""
        self.bump_mocktime(10 * 60 + 1, nodes=[n for i, n in enumerate(self.nodes) if i not in self.left_behind])
        self.generate(self.nodes[0], 1, sync_fun=self.sync_connected)

    def verified_as(self, node, mn):
        return any(peer.get('verified_proregtx_hash') == mn.proTxHash for peer in node.getpeerinfo())

    def run_test(self):
        node = self.nodes[0]
        self.left_behind = set()
        # no quorums in this test: nothing gets a ChainLock or an InstantSend lock
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)

        self.test_switch_waits_for_keys()
        # One funded address per provider transaction below. Made after the last ordinary wallet
        # payment, which could spend them.
        self.fee_addresses = [node.getnewaddress() for _ in range(20)]
        for address in self.fee_addresses:
            node.sendtoaddress(address, 0.01)
        self.mine_unlocked()
        self.test_before_the_switch()
        self.test_after_the_switch()
        self.test_mnauth()

    def fee(self):
        return self.fee_addresses.pop()

    def test_switch_waits_for_keys(self):
        node = self.nodes[0]
        mns = self.mninfo
        self.log.info("With keys on 3 of 5 masternodes the checks fail and the exclusive stage does not start")
        self.register_p384_keys(mns[:3])
        self.mine_to(CHECKS[0] + 1)
        stages = self.stages()
        assert_equal(stages['stage'], 'shadow')
        assert 'exclusive_height' not in stages
        rule = stages['exclusive_rule']
        assert_equal({k: rule[k] for k in ('earliest_height', 'period', 'key_percent', 'needs_quorums')},
                     {'earliest_height': EARLIEST_HEIGHT, 'period': PERIOD, 'key_percent': KEY_PERCENT, 'needs_quorums': False})
        assert_equal((rule['valid_masternodes'], rule['masternodes_with_key'], rule['would_pass']), (5, 3, False))
        assert_equal(rule['next_check_after_height'], CHECKS[1])

        # past the height at which the stage could start at the earliest, and past the second check
        self.mine_to(CHECKS[1] + 2)
        assert node.getblockcount() > EARLIEST_HEIGHT
        stages = self.stages()
        assert_equal(stages['stage'], 'shadow')
        assert 'exclusive_height' not in stages
        assert_equal(stages['exclusive_rule']['next_check_after_height'], CHECKS[2])

        self.log.info("With a fourth key the next check passes, and the stage starts one period later")
        self.register_p384_keys([mns[3]])
        self.mine_to(CHECKS[2] - 1)
        stages = self.stages()
        assert 'exclusive_height' not in stages
        assert_equal((stages['exclusive_rule']['masternodes_with_key'], stages['exclusive_rule']['would_pass']), (4, True))
        self.generate(node, 1)
        for n in self.nodes:
            stages = self.stages(n)
            assert_equal(stages['stage'], 'shadow')
            assert_equal(stages['exclusive_height'], EXCLUSIVE_HEIGHT)
            assert 'next_check_after_height' not in stages['exclusive_rule']

        self.log.info("The decision belongs to the chain: without the block that was checked it is undone")
        checked = node.getbestblockhash()
        node.invalidateblock(checked)
        assert_equal(node.getblockcount(), CHECKS[2] - 1)
        assert 'exclusive_height' not in self.stages()
        node.reconsiderblock(checked)
        assert_equal(node.getbestblockhash(), checked)
        assert_equal(self.stages()['exclusive_height'], EXCLUSIVE_HEIGHT)

    def test_before_the_switch(self):
        node = self.nodes[0]
        mns = self.mninfo
        self.log.info("Before the switch the BLS operator key cannot replace a P-384 key; the P-384 key can")
        new_key = node.p384('generate')
        assert_raises_rpc_error(-1, "bad-protx-p384-auth", node.protx, 'update_p384_key', mns[0].proTxHash,
                                new_key['secret'], mns[0].keyOperator, self.fee())
        node.protx('update_p384_key', mns[0].proTxHash, new_key['secret'], mns[0].keyOperatorP384, self.fee())
        self.log.info("A service update authorised by the P-384 operator key is valid as soon as keys are")
        node.protx('update_service', mns[1].proTxHash, [f'127.0.0.2:{mns[1].nodePort}'], mns[1].keyOperatorP384, "", self.fee())
        # somebody else's P-384 key is not this masternode's
        assert_raises_rpc_error(-8, "does not belong to the registered P-384 public key", node.protx, 'update_service',
                                mns[2].proTxHash, [f'127.0.0.3:{mns[2].nodePort}'], mns[1].keyOperatorP384, "", self.fee())
        self.mine_unlocked()
        assert_equal(self.state(mns[0])['pubKeyOperatorP384'], new_key['public'])
        mns[0].keyOperatorP384 = new_key['secret']
        assert_equal(self.state(mns[1])['addresses']['core_p2p'], [f'127.0.0.2:{mns[1].nodePort}'])

        self.log.info("A BLS-authorised transaction waiting in the mempool is dropped when the stage starts")
        self.mine_to(EXCLUSIVE_HEIGHT - 2)
        assert_equal(self.stages()['stage'], 'shadow')
        # One masternode misses the start of the stage (see test_mnauth)
        self.isolate_node(mns[4].nodeIdx)
        self.left_behind.add(mns[4].nodeIdx)
        waiting = node.protx('update_service', mns[2].proTxHash, [f'127.0.0.3:{mns[2].nodePort}'], mns[2].keyOperator, "", self.fee())
        assert waiting in node.getrawmempool()
        self.generate(node, 1, sync_fun=self.sync_connected)
        assert_equal(self.stages()['stage'], 'exclusive')
        assert waiting not in node.getrawmempool()
        # and the first block of the stage is mined
        self.generate(node, 1, sync_fun=self.sync_connected)
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT)

    def test_after_the_switch(self):
        node = self.nodes[0]
        mns = self.mninfo
        self.log.info("After the switch a BLS operator signature authorises nothing")
        assert_raises_rpc_error(-1, "bad-protx-p384-auth-required", node.protx, 'update_service', mns[2].proTxHash,
                                [f'127.0.0.3:{mns[2].nodePort}'], mns[2].keyOperator, "", self.fee())
        assert_raises_rpc_error(-1, "bad-protx-p384-auth-required", node.protx, 'revoke', mns[2].proTxHash,
                                mns[2].keyOperator, 1, self.fee())
        # not even the first key of a masternode that has none
        assert 'pubKeyOperatorP384' not in self.state(mns[4])
        assert_raises_rpc_error(-1, "bad-protx-p384-auth", node.protx, 'update_p384_key', mns[4].proTxHash,
                                mns[4].keyOperatorP384, mns[4].keyOperator, self.fee())
        unchanged = self.state(mns[2])
        assert_equal(unchanged['PoSeBanHeight'], -1)
        assert_equal(unchanged['addresses']['core_p2p'], [f'127.0.0.1:{mns[2].nodePort}'])

        self.log.info("The owner gives a masternode its P-384 key; the P-384 key updates the service")
        node.protx('update_p384_key', mns[4].proTxHash, mns[4].keyOperatorP384, "owner", self.fee())
        node.protx('update_service', mns[2].proTxHash, [f'127.0.0.3:{mns[2].nodePort}'], mns[2].keyOperatorP384, "", self.fee())
        self.log.info("A revocation with a signature that is not the P-384 key's is refused")
        tx = tx_from_hex(node.protx('revoke', mns[3].proTxHash, mns[3].keyOperatorP384, 1, self.fee(), False))
        tx.vExtraPayload = tx.vExtraPayload[:-1] + bytes([tx.vExtraPayload[-1] ^ 1])
        tx.rehash()
        assert_raises_rpc_error(-26, "bad-protx-sig", node.sendrawtransaction, tx.serialize().hex())
        self.mine_unlocked()
        assert_equal(self.state(mns[4])['pubKeyOperatorP384'], node.p384('fromsecret', mns[4].keyOperatorP384)['public'])
        assert_equal(self.state(mns[2])['addresses']['core_p2p'], [f'127.0.0.3:{mns[2].nodePort}'])
        assert_equal(self.state(mns[3])['PoSeBanHeight'], -1)

        self.log.info("The P-384 key revokes; the owner then names a new operator, who gets a key from the owner")
        node.protx('revoke', mns[3].proTxHash, mns[3].keyOperatorP384, 1, self.fee())
        # its peers drop a masternode whose operator key is gone, as they always did
        self.bump_mocktime(10 * 60 + 1, nodes=[n for i, n in enumerate(self.nodes) if i not in self.left_behind])
        self.generate(node, 1, sync_fun=self.no_op)
        revoked_node = self.nodes[mns[3].nodeIdx]
        self.wait_until(lambda: revoked_node.getconnectioncount() == 0, timeout=30)
        self.connect_nodes(mns[3].nodeIdx, 0)
        self.sync_connected()
        revoked = self.state(mns[3])
        assert revoked['PoSeBanHeight'] > 0
        assert 'pubKeyOperatorP384' not in revoked
        new_bls = node.bls('generate')
        new_p384 = node.p384('generate')
        node.protx('update_registrar', mns[3].proTxHash, new_bls['public'], "", "", self.fee())
        self.mine_unlocked()
        # the new operator's BLS key authorises neither a P-384 key nor the service update that revives
        assert_raises_rpc_error(-1, "bad-protx-p384-auth", node.protx, 'update_p384_key', mns[3].proTxHash,
                                new_p384['secret'], new_bls['secret'], self.fee())
        assert_raises_rpc_error(-1, "bad-protx-p384-auth-required", node.protx, 'update_service', mns[3].proTxHash,
                                [f'127.0.0.1:{mns[3].nodePort}'], new_bls['secret'], "", self.fee())
        node.protx('update_p384_key', mns[3].proTxHash, new_p384['secret'], "owner", self.fee())
        self.mine_unlocked()
        node.protx('update_service', mns[3].proTxHash, [f'127.0.0.1:{mns[3].nodePort}'], new_p384['secret'], "", self.fee())
        self.mine_unlocked()
        revived = self.state(mns[3])
        assert_equal(revived['PoSeBanHeight'], -1)
        assert_equal(revived['pubKeyOperatorP384'], new_p384['public'])

    def test_mnauth(self):
        mns = self.mninfo
        behind = self.nodes[mns[4].nodeIdx]
        witness = self.nodes[mns[2].nodeIdx]
        self.log.info("A masternode proves itself to its peers with the P-384 operator key; a BLS signature no longer does")
        # The masternode that missed the start of the stage still signs with BLS. Its signature
        # is genuine, which is what a forger's would look like, and it is not taken.
        assert_equal(behind.getblockcount(), EXCLUSIVE_HEIGHT - 2)
        with witness.assert_debug_log(["BLS mnauth not accepted in the exclusive stage"], timeout=10):
            self.reconnect_isolated_node(mns[4].nodeIdx, mns[2].nodeIdx)
            self.left_behind.clear()
            self.sync_blocks()
        assert not self.verified_as(witness, mns[4])
        # Once it follows the chain it signs with the P-384 key the owner registered for it.
        # (Masternodes that share no quorum then drop the connection again, so the log is the witness.)
        self.disconnect_nodes(mns[4].nodeIdx, mns[2].nodeIdx)
        with witness.assert_debug_log([f"Valid MNAUTH for {mns[4].proTxHash}"], timeout=10):
            self.connect_nodes(mns[4].nodeIdx, mns[2].nodeIdx)

        # The masternode whose key was replaced still runs with the old one: its proof fails
        stale = mns[0].nodeIdx
        self.disconnect_nodes(stale, mns[2].nodeIdx)
        with witness.assert_debug_log(["mnauthp384 signature verification failed"], timeout=10):
            self.connect_nodes(stale, mns[2].nodeIdx)
        assert not self.verified_as(witness, mns[0])
        self.sync_all()


if __name__ == '__main__':
    LLMQP384SwitchTest().main()
