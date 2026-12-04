#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The start of the exclusive stage of p384tvrf, and who may act for a masternode after it.

The exclusive stage does not start at a height. The chain is checked every `period` blocks:
v24 must be active and a share of the valid masternodes must hold a registered P-384 operator
key. A check that passes names the block `period + 1` after it, and the stage starts there if
the check before that block passes as well. The outcome of a check is recorded with the chain
state, bound to the parameters it was made under: the ones a check reads, and no others. A node
that has the height fixed in its chain parameters, as a release that buries the switch would,
reads no record and follows the same chain.

From that stage on a BLS operator signature authorises nothing: a service update or a
revocation needs the masternode's P-384 operator key, and a P-384 key is set by the key it
replaces or by the owner. Each action is tried here with the BLS key, which stands in for
somebody who can forge BLS signatures, and is refused; the same action with the P-384 key
works.
"""

from test_framework.messages import tx_from_hex
from test_framework.test_framework import DashTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync

ACTIVATION_HEIGHT = 300
DKG_DELAY = 10
SIGNING_DELAY = 20
EXCLUSIVE_DELAY = 44
PERIOD = 12
KEY_PERCENT = 80
# a period above the delay: its sequence of check heights starts before the deployment does
LONG_PERIOD = 60
# v24 becomes active between the second check and the third
V24_HEIGHT = 350
EARLIEST_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
# The chain is checked after these blocks
FIRST_CHECK = EARLIEST_HEIGHT - PERIOD - 1
CHECKS = [FIRST_CHECK + i * PERIOD for i in range(4)]
# The third check is the first that passes; the fourth, after the block before the named one, confirms it
EXCLUSIVE_HEIGHT = CHECKS[2] + 1 + PERIOD
assert CHECKS[1] < V24_HEIGHT <= CHECKS[2] and CHECKS[3] == EXCLUSIVE_HEIGHT - 1


class LLMQP384SwitchTest(DashTestFramework):
    def set_test_params(self):
        self.set_dash_test_params(6, 5)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            # the exclusive stage starts only on a chain where v24 is active
            args.append(f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0")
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
        self.test_records()
        # One funded address per provider transaction below. Made after the last ordinary wallet
        # payment, which could spend them.
        self.fee_addresses = [node.getnewaddress() for _ in range(32)]
        for address in self.fee_addresses:
            node.sendtoaddress(address, 0.01)
        self.mine_unlocked()
        self.test_before_the_switch()
        self.test_after_the_switch()
        self.test_mnauth()
        self.test_fixed_height()
        self.test_pruned()

    def fee(self):
        return self.fee_addresses.pop()

    def test_switch_waits_for_keys(self):
        node = self.nodes[0]
        mns = self.mninfo
        self.log.info("With keys on 3 of 5 masternodes the check fails and the exclusive stage does not start")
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

        self.log.info("With a fourth key but without v24 the next check fails too")
        self.register_p384_keys([mns[3]])
        self.mine_to(CHECKS[1] - 1)
        rule = self.stages()['exclusive_rule']
        assert_equal((rule['masternodes_with_key'], rule['v24_active'], rule['would_pass']), (4, False, False))
        # past the height at which the stage could start at the earliest, and past the second check
        self.mine_to(CHECKS[1] + 2)
        assert node.getblockcount() > EARLIEST_HEIGHT
        stages = self.stages()
        assert_equal(stages['stage'], 'shadow')
        assert 'exclusive_height' not in stages
        assert_equal(stages['exclusive_rule']['next_check_after_height'], CHECKS[2])

        self.log.info("With v24 active the next check passes and names a height; the check before that height must pass too")
        self.mine_to(CHECKS[2] - 1)
        stages = self.stages()
        assert 'exclusive_height' not in stages
        rule = stages['exclusive_rule']
        assert_equal((rule['masternodes_with_key'], rule['v24_active'], rule['would_pass']), (4, True, True))
        self.generate(node, 1)
        for n in self.nodes:
            stages = self.stages(n)
            assert_equal(stages['stage'], 'shadow')
            assert_equal((stages['exclusive_height'], stages['exclusive_height_final']), (EXCLUSIVE_HEIGHT, False))
            assert_equal(stages['exclusive_rule']['next_check_after_height'], CHECKS[3])

        self.log.info("The decision belongs to the chain: without the block that was checked it is undone")
        checked = node.getbestblockhash()
        node.invalidateblock(checked)
        assert_equal(node.getblockcount(), CHECKS[2] - 1)
        assert 'exclusive_height' not in self.stages()
        node.reconsiderblock(checked)
        assert_equal(node.getbestblockhash(), checked)
        assert_equal(self.stages()['exclusive_height'], EXCLUSIVE_HEIGHT)

    def connect_to_controller(self):
        # masternodes prove themselves when they connect, and are heard once the node has finished its sync
        force_finish_mnsync(self.nodes[0])
        for i in range(1, self.num_nodes):
            self.connect_nodes(i, 0)

    def restart_controller(self, extra_args):
        self.restart_node(0, extra_args)
        self.connect_to_controller()

    def test_records(self):
        """The recorded check is the same after every way of restarting, and is not read under other parameters."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        args = list(node.extra_args)

        def at_tip(named):
            self.wait_until(lambda: node.getbestblockhash() == tip)
            assert_equal(self.stages().get('exclusive_height'), named)

        self.log.info("The named height is the same after a restart, a rebuilt chain state, a reindex and a kill")
        for extra in ([], ["-reindex-chainstate"], ["-reindex"]):
            self.restart_controller(args + extra)
            at_tip(EXCLUSIVE_HEIGHT)
        # killed with the checked block connected and nothing flushed since
        node.invalidateblock(tip)
        node.reconsiderblock(tip)
        node.kill_process()
        self.start_node(0, args)
        self.connect_to_controller()
        at_tip(EXCLUSIVE_HEIGHT)

        self.log.info("A height fixed for the start is compared with the record: the named one starts, another one does not")
        self.restart_controller(args + [f"-p384tvrfexclusiveheight={EXCLUSIVE_HEIGHT}"])
        at_tip(EXCLUSIVE_HEIGHT)
        self.stop_node(0)
        # the rule can name another height on this chain after it has withdrawn this one, and not before
        after_withdrawal = CHECKS[2] + 3 * PERIOD + 1
        for wrong in (EXCLUSIVE_HEIGHT - PERIOD, EXCLUSIVE_HEIGHT + 1, after_withdrawal - 1):
            node.assert_start_raises_init_error(args + [f"-p384tvrfexclusiveheight={wrong}"],
                                                f"p384tvrf is fixed at height {wrong} for this start.*check after block {CHECKS[2]} "
                                                f"had named height {EXCLUSIVE_HEIGHT}\\..*-reindex-chainstate", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, args + [f"-p384tvrfexclusiveheight={after_withdrawal}"])
        at_tip(after_withdrawal)
        self.restart_controller(args)
        at_tip(EXCLUSIVE_HEIGHT)

        self.log.info("With the height fixed the rule goes on recording what it decides, and the node compares at each check")
        # A node that is below the first check has nothing to compare with when it starts. Under
        # a height that the chain does not decide it stops at the check that says so.
        self.stop_node(0)
        wrong = EXCLUSIVE_HEIGHT + 1
        node.assert_start_raises_init_error(args + [f"-p384tvrfexclusiveheight={wrong}", "-reindex-chainstate"],
                                            "A fatal internal error occurred", match=ErrorMatch.PARTIAL_REGEX)
        with open(node.debug_log_path, encoding='utf8') as log:
            assert (f"p384tvrf is fixed at height {wrong} for this start, but the switch rule's check after block {CHECKS[2]} "
                    f"had named height {EXCLUSIVE_HEIGHT}") in log.read()
        # Under the height that the chain decides it builds the records that the rule builds: the
        # chain state is used under the rule afterwards
        self.start_node(0, args + [f"-p384tvrfexclusiveheight={EXCLUSIVE_HEIGHT}", "-reindex-chainstate"])
        at_tip(EXCLUSIVE_HEIGHT)
        self.restart_controller(args)
        at_tip(EXCLUSIVE_HEIGHT)

        self.log.info("What no check reads can change: the timeout of the deployment, which is active")
        unread = [a.replace("p384tvrf:0:999999999999:", "p384tvrf:0:999999999998:") for a in args]
        assert unread != args
        self.restart_controller(unread)
        at_tip(EXCLUSIVE_HEIGHT)

        self.log.info("What a check reads cannot: a check that had v24 active is not used on a chain where it is not")
        late_v24 = [a.replace(f"v24:0:999999999999:{V24_HEIGHT}:", f"v24:0:999999999999:{V24_HEIGHT + 100}:") for a in args]
        assert late_v24 != args
        self.stop_node(0)
        node.assert_start_raises_init_error(late_v24, "no record under the current parameters of the p384tvrf switch check.*-reindex-chainstate",
                                            match=ErrorMatch.PARTIAL_REGEX)
        # A node that prunes cannot rebuild from its own blocks and is told so
        node.assert_start_raises_init_error(late_v24 + ["-prune=1"], "no record under the current parameters of the p384tvrf switch check.*"
                                            "restart with -reindex \\(the node prunes blocks", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, args)
        self.connect_to_controller()
        at_tip(EXCLUSIVE_HEIGHT)

        self.log.info("A chain state built under one rule is not used under another: the node refuses to start until it is rebuilt")
        changed = [a.replace(f":{KEY_PERCENT}:0", ":100:0") if a.startswith("-p384tvrfdelays=") else a for a in args]
        assert changed != args
        self.stop_node(0)
        node.assert_start_raises_init_error(changed, "built under other parameters of the p384tvrf switch rule", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, changed + ["-reindex-chainstate"])
        self.wait_until(lambda: node.getbestblockhash() == tip)
        stages = self.stages()
        # 4 of 5 is not 100%: under this rule no check has passed, and the node says so after any restart
        assert_equal((stages['exclusive_rule']['key_percent'], stages['exclusive_rule']['would_pass']), (100, False))
        assert 'exclusive_height' not in stages
        self.restart_node(0, changed)
        assert 'exclusive_height' not in self.stages()

        self.log.info("On a chain on which the rule has named no height, a fixed height below what the rule can still reach is refused")
        self.stop_node(0)
        reachable = CHECKS[2] + 2 * PERIOD + 1
        for wrong in (CHECKS[1], EXCLUSIVE_HEIGHT, reachable - 1):
            node.assert_start_raises_init_error(changed + [f"-p384tvrfexclusiveheight={wrong}"],
                                                f"p384tvrf is fixed at height {wrong} for this start.*check after block {CHECKS[2]} had named "
                                                f"no height, so that the stage could start at height {reachable} at the earliest", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, changed + [f"-p384tvrfexclusiveheight={reachable}"])
        assert_equal(self.stages()['exclusive_height'], reachable)

        self.log.info("With a period longer than the delay the first check is the first of its sequence that the deployment reaches")
        long_period = [a.replace(f":{PERIOD}:{KEY_PERCENT}:0", f":{LONG_PERIOD}:{KEY_PERCENT}:0") if a.startswith("-p384tvrfdelays=") else a for a in args]
        assert long_period != args
        self.stop_node(0)
        self.start_node(0, long_period + ["-reindex-chainstate"])
        self.wait_until(lambda: node.getbestblockhash() == tip)
        stages = self.stages()
        # the sequence starts before the deployment; its first block at or above the activation is checked, without v24
        first_long_check = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY - LONG_PERIOD - 1 + LONG_PERIOD
        assert ACTIVATION_HEIGHT - 1 <= first_long_check < V24_HEIGHT <= node.getblockcount() < first_long_check + LONG_PERIOD
        assert 'exclusive_height' not in stages
        assert_equal((stages['exclusive_rule']['period'], stages['exclusive_rule']['next_check_after_height']),
                     (LONG_PERIOD, first_long_check + LONG_PERIOD))

        self.log.info("Nor is a chain state that was built with the deployment used without it")
        self.stop_node(0)
        without = [a for a in args if "p384tvrf" not in a]
        node.assert_start_raises_init_error(without, "built under other parameters of the p384tvrf switch rule", match=ErrorMatch.PARTIAL_REGEX)
        node.assert_start_raises_init_error(args, "built under other parameters of the p384tvrf switch rule", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, args + ["-reindex-chainstate"])
        self.connect_to_controller()
        at_tip(EXCLUSIVE_HEIGHT)
        self.sync_blocks()
        self.wait_until(lambda: all(self.verified_as(node, mn) for mn in self.mninfo))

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

        self.test_same_block_authority()

        self.log.info("Masternodes prove themselves with the P-384 key next to the BLS key before the switch")
        self.mine_to(EXCLUSIVE_HEIGHT - 2)
        stages = self.stages()
        assert_equal((stages['stage'], stages['exclusive_height_final']), ('shadow', False))

        def masternode_peers():
            return {p['verified_proregtx_hash']: p for p in node.getpeerinfo() if 'verified_proregtx_hash' in p}
        before = masternode_peers()
        assert_equal(set(before), {mn.proTxHash for mn in mns})
        # mns[0] runs with the key that was replaced above, and mns[4] has none
        proved = {mn.proTxHash for mn in mns[1:4]}
        assert_equal({h for h, p in before.items() if 'verified_p384_pubkey_hash' in p}, proved)

        self.log.info("A BLS-authorised transaction waiting in the mempool is dropped when the stage starts")
        waiting = node.protx('update_service', mns[2].proTxHash, [f'127.0.0.3:{mns[2].nodePort}'], mns[2].keyOperator, "", self.fee())
        assert waiting in node.getrawmempool()
        self.generate(node, 1)
        stages = self.stages()
        assert_equal((stages['stage'], stages['exclusive_height'], stages['exclusive_height_final']), ('exclusive', EXCLUSIVE_HEIGHT, True))
        assert 'next_check_after_height' not in stages['exclusive_rule']
        assert waiting not in node.getrawmempool()

        self.log.info("With the first block of the stage a peer that is a masternode by a BLS proof alone is one no longer")
        with node.assert_debug_log(["proved itself with its BLS key only"]):
            self.generate(node, 1, sync_fun=self.no_op)
            self.wait_until(lambda: set(masternode_peers()) == proved)
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT)
        after = masternode_peers()
        # the others keep their connection: the proof they gave before the switch stands
        assert_equal({h: p['id'] for h, p in after.items()}, {h: before[h]['id'] for h in proved})
        assert all('verified_p384_pubkey_hash' in p for p in after.values())
        self.left_behind = {mns[0].nodeIdx, mns[4].nodeIdx}
        self.sync_connected()

    def test_same_block_authority(self):
        """A signature by an operator key is checked against the masternode list of the block before.
        It does not hold if an earlier transaction of the same block changed the operator's keys."""
        node = self.nodes[0]
        mns = self.mninfo
        self.log.info("In one block, a transaction signed by an operator key does not follow a change of that masternode's operator keys")
        address = node.getnewaddress()
        # the owner hands mns[1] to a new operator; the old operator's P-384 key updates the service or replaces itself
        handover = node.protx('update_registrar', mns[1].proTxHash, node.bls('generate')['public'], "", "", self.fee(), False)
        service = node.protx('update_service', mns[1].proTxHash, [f'127.0.0.9:{mns[1].nodePort}'], mns[1].keyOperatorP384, "", self.fee(), False)
        key_change = node.protx('update_p384_key', mns[1].proTxHash, node.p384('generate')['secret'], mns[1].keyOperatorP384, self.fee(), False)
        # the owner hands mns[4], which has no P-384 key, to a new operator; the old operator's BLS key gives it one
        handover_keyless = node.protx('update_registrar', mns[4].proTxHash, node.bls('generate')['public'], "", "", self.fee(), False)
        first_key = node.protx('update_p384_key', mns[4].proTxHash, node.p384('generate')['secret'], mns[4].keyOperator, self.fee(), False)
        for block in ([handover, service], [handover, key_change], [handover_keyless, first_key], [key_change, service]):
            assert_raises_rpc_error(-25, "bad-protx-stale-auth", self.generateblock, node, address, block, sync_fun=self.no_op)
        # each of them is valid alone
        for tx in (handover, service, key_change, handover_keyless, first_key):
            assert_equal(node.testmempoolaccept([tx])[0]['allowed'], True)

        self.log.info("The mempool holds one transaction at a time that changes a masternode's operator keys")
        # mns[0] changes its key once more while its owner wants to hand it to another operator
        another_key = node.p384('generate')
        handover = node.protx('update_registrar', mns[0].proTxHash, node.bls('generate')['public'], "", "", self.fee(), False)
        node.protx('update_p384_key', mns[0].proTxHash, another_key['secret'], mns[0].keyOperatorP384, self.fee())
        assert_equal(node.testmempoolaccept([handover])[0]['reject-reason'], 'protx-dup')
        self.mine_unlocked()
        assert_equal(self.state(mns[0])['pubKeyOperatorP384'], another_key['public'])
        mns[0].keyOperatorP384 = another_key['secret']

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

        self.log.info("A miner that holds a service update and a handover of one masternode builds a block that is valid")
        # in a block the two are valid in one order only (test_same_block_authority): the miner puts
        # what the operator key signed first, and the block it makes passes its own validation
        handover = node.protx('update_registrar', mns[3].proTxHash, node.bls('generate')['public'], "", "", self.fee())
        service = node.protx('update_service', mns[3].proTxHash, [f'127.0.0.5:{mns[3].nodePort}'], new_p384['secret'], "", self.fee())
        assert_equal(set(node.getrawmempool()), {handover, service})
        self.bump_mocktime(10 * 60 + 1, nodes=[n for i, n in enumerate(self.nodes) if i not in self.left_behind])
        mined = node.getblock(self.generate(node, 1, sync_fun=self.sync_connected)[0])['tx']
        assert mined.index(service) < mined.index(handover)
        # the handover came last: the new operator has no P-384 key yet and has to announce its service
        handed_over = self.state(mns[3])
        assert handed_over['PoSeBanHeight'] > 0
        assert 'pubKeyOperatorP384' not in handed_over

    def test_mnauth(self):
        node = self.nodes[0]
        mns = self.mninfo
        behind = self.nodes[mns[4].nodeIdx]
        witness = self.nodes[mns[2].nodeIdx]
        self.log.info("A masternode proves itself to its peers with the P-384 operator key; a BLS signature no longer does")
        # A masternode that has not seen the start of the stage still signs with BLS. Its signature
        # is genuine, which is what a forger's would look like, and it is not taken.
        last_shadow = node.getblockhash(EXCLUSIVE_HEIGHT - 1)
        behind.invalidateblock(last_shadow)
        assert_equal(behind.getblockcount(), EXCLUSIVE_HEIGHT - 2)
        with witness.assert_debug_log(["BLS mnauth not accepted in the exclusive stage"], timeout=10):
            self.connect_nodes(mns[4].nodeIdx, mns[2].nodeIdx)
        assert not self.verified_as(witness, mns[4])
        self.disconnect_nodes(mns[4].nodeIdx, mns[2].nodeIdx)
        # Once it follows the chain it signs with the P-384 key the owner registered for it, also on
        # a connection it made before
        with node.assert_debug_log([f"Valid MNAUTH for {mns[4].proTxHash}"], timeout=30):
            self.connect_nodes(mns[4].nodeIdx, 0)
            behind.reconsiderblock(last_shadow)
            self.left_behind.discard(mns[4].nodeIdx)
            # Headers that reached it while the block was invalid were refused and are not sent
            # again by themselves: the next block brings them
            self.generate(node, 1, sync_fun=self.sync_connected)
        assert 'verified_p384_pubkey_hash' in next(p for p in node.getpeerinfo() if p.get('verified_proregtx_hash') == mns[4].proTxHash)
        # (Masternodes that share no quorum then drop the connection again, so the log is the witness.)
        with witness.assert_debug_log([f"Valid MNAUTH for {mns[4].proTxHash}"], timeout=10):
            self.connect_nodes(mns[4].nodeIdx, mns[2].nodeIdx)

        # The masternode whose key was replaced still runs with the old one: it has nothing to prove itself with
        stale = mns[0].nodeIdx
        with witness.assert_debug_log([], unexpected_msgs=[f"Valid MNAUTH for {mns[0].proTxHash}"], timeout=2):
            self.connect_nodes(stale, mns[2].nodeIdx)
        assert not self.verified_as(witness, mns[0])
        self.connect_nodes(stale, 0)
        self.left_behind.clear()
        self.sync_all()
        assert not self.verified_as(node, mns[0])

    def test_fixed_height(self):
        """A release that buries the switch has its height in the chain parameters. The rule's checks
        are still made and recorded, for the comparison with that height and for nothing else."""
        node = self.nodes[0]
        args = list(node.extra_args)
        fixed = args + [f"-p384tvrfexclusiveheight={EXCLUSIVE_HEIGHT}"]
        tip = node.getbestblockhash()
        node_height = node.getblockcount()
        by_rule = self.stages()
        assert_equal((by_rule['stage'], by_rule['exclusive_height'], by_rule['exclusive_height_final']), ('exclusive', EXCLUSIVE_HEIGHT, True))

        self.log.info("A node with another height fixed does not start on the chain state that the rule built")
        self.stop_node(0)
        for wrong in (EXCLUSIVE_HEIGHT - 1, EXCLUSIVE_HEIGHT + PERIOD, node_height + 100):
            node.assert_start_raises_init_error(args + [f"-p384tvrfexclusiveheight={wrong}"],
                                                f"p384tvrf is fixed at height {wrong} for this start.*check after block [0-9]+ had decided "
                                                f"height {EXCLUSIVE_HEIGHT}\\.", match=ErrorMatch.PARTIAL_REGEX)
        self.log.info("With the height the rule decided it does")
        self.start_node(0, fixed)
        self.connect_to_controller()
        assert_equal(node.getbestblockhash(), tip)
        stages = self.stages()
        assert_equal((stages['stage'], stages['exclusive_height'], stages['exclusive_height_final']), ('exclusive', EXCLUSIVE_HEIGHT, True))
        assert 'exclusive_rule' not in stages
        self.log.info("It builds the same chain state from the blocks, and the nodes that go by the rule follow its blocks")
        self.restart_controller(fixed + ["-reindex-chainstate"])
        self.wait_until(lambda: node.getbestblockhash() == tip)
        assert_equal(self.stages()['stage'], 'exclusive')
        # a BLS operator signature authorises nothing here either
        assert_raises_rpc_error(-1, "bad-protx-p384-auth-required", node.protx, 'update_service', self.mninfo[2].proTxHash,
                                [f'127.0.0.4:{self.mninfo[2].nodePort}'], self.mninfo[2].keyOperator, "", self.fee())
        # past the next block the rule checks the chain after
        self.generate(node, PERIOD + 1, sync_fun=self.sync_all)
        self.generate(self.nodes[1], 1, sync_fun=self.sync_all)
        # the stage before the fixed height is the one the rule had there
        assert_equal(node.getdeploymentinfo(node.getblockhash(EXCLUSIVE_HEIGHT - 2))['deployments']['p384tvrf']['stages']['stage'], 'shadow')

        self.log.info("The other way round: with the height fixed the rule's records were kept, and the chain state is used under the rule")
        self.restart_controller(args)
        self.sync_all()
        assert_equal(self.stages()['exclusive_height'], EXCLUSIVE_HEIGHT)

    def test_pruned(self):
        """The records are with the chain state: a node that has pruned the blocks of the switch has them."""
        node = self.nodes[0]
        args = list(node.extra_args)
        pruning = args + ["-prune=1", "-fastprune", "-txindex=0", "-disablegovernance"]
        governance_off = "Warning: You are starting with governance validation disabled."

        def restart_pruning(extra_args):
            self.stop_node(0, expected_stderr=governance_off)
            self.start_node(0, extra_args)
            self.connect_to_controller()

        self.log.info("A node prunes every block up to well past the switch")
        self.restart_controller(pruning)
        first_kept = node.getblockcount() + 1
        # every block so far is in the first block file, which goes once the last of them is 288 deep
        for _ in range(3):
            self.bump_mocktime(100)
            self.generate(node, 100, sync_fun=self.sync_all)
        node.pruneblockchain(first_kept)
        assert_raises_rpc_error(-1, "Block not available (pruned data)", node.getblock, node.getblockhash(EXCLUSIVE_HEIGHT - 1))
        restart_pruning(pruning)
        stages = self.stages()
        assert_equal((stages['stage'], stages['exclusive_height'], stages['exclusive_height_final']), ('exclusive', EXCLUSIVE_HEIGHT, True))
        # the stage of a block whose data is gone is answered from the records
        assert_equal(node.getdeploymentinfo(node.getblockhash(EXCLUSIVE_HEIGHT - 2))['deployments']['p384tvrf']['stages']['stage'], 'shadow')
        assert_equal(node.getdeploymentinfo(node.getblockhash(EXCLUSIVE_HEIGHT - 1))['deployments']['p384tvrf']['stages']['stage'], 'exclusive')
        self.generate(self.nodes[1], 1, sync_fun=self.sync_all)
        self.log.info("With the height fixed it starts as well")
        restart_pruning(pruning + [f"-p384tvrfexclusiveheight={EXCLUSIVE_HEIGHT}"])
        assert_equal(self.stages()['stage'], 'exclusive')
        self.generate(node, 1, sync_fun=self.sync_all)
        self.stop_node(0, expected_stderr=governance_off)


if __name__ == '__main__':
    LLMQP384SwitchTest().main()
