#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend under the p384tvrf deployment.

The P-384 InstantSend quorum type rotates like the BLS one. Until the exclusive
stage transactions are locked by the BLS quorums as always; from it they are
locked by the P-384 quorums, with a version 2 lock that carries a certificate.
"""

import os
import random
import re
import time

from test_framework.messages import hash256, msg_generic, ser_compact_size, ser_string, ser_uint256, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, softfork_active
from test_framework import p384, tvrf

ACTIVATION_HEIGHT = 200
DKG_DELAY = 8
SIGNING_DELAY = 16
EXCLUSIVE_DELAY = 180
EXCLUSIVE_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
LLMQ_TEST_DIP0024 = 103
LLMQ_P384_INSTANTSEND = 121
# llmq::BLS_LOCKS_CUT_DELAY, in seconds
BLS_LOCKS_CUT_DELAY = 60


class LLMQP384InstantSendTest(DashTestFramework):
    def set_test_params(self):
        # node 0 has the wallet, nodes 1-3 are plain nodes that the test peers talk to, nodes 4-7 are masternodes
        self.set_dash_test_params(8, 4)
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

    def lock_request(self, txid):
        """The request id of the lock of a transaction and the outpoints it pins."""
        tx = tx_from_hex(self.nodes[0].getrawtransaction(txid))
        data = ser_string(b"islock") + ser_compact_size(len(tx.vin))
        for txin in tx.vin:
            data += txin.prevout.serialize()
        return hash256(data), [txin.prevout for txin in tx.vin]

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()

        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')

        self.log.info("The P-384 InstantSend quorums form by rotation next to the BLS ones")
        (quorum_0, quorum_1) = self.mine_cycle_quorum()
        quorums = node.quorum('list')
        assert_equal(sorted(quorums['llmq_p384_instantsend']), sorted(quorums['llmq_test_dip0024']))
        assert_equal(len(quorums['llmq_p384_instantsend']), 2)
        for quorum_hash in quorums['llmq_p384_instantsend']:
            bls_info = node.quorum('info', LLMQ_TEST_DIP0024, quorum_hash)
            p384_info = node.quorum('info', LLMQ_P384_INSTANTSEND, quorum_hash)
            # the selection is salted with the quorum type: the same masternodes here, in another order
            assert_equal(sorted(m['proTxHash'] for m in p384_info['members']), sorted(m['proTxHash'] for m in bls_info['members']))
            assert_equal(p384_info['quorumIndex'], bls_info['quorumIndex'])
            assert all(member['valid'] for member in p384_info['members'])
        assert node.getblockcount() < EXCLUSIVE_HEIGHT - 1

        self.log.info("Before the exclusive stage a transaction gets a BLS lock")
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        [lock] = node.getislocks([txid])
        assert 'scheme' not in lock
        assert_equal(len(lock['signature']), 192)

        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, EXCLUSIVE_HEIGHT - 3 - node.getblockcount())
        # a transaction that the BLS quorum locks before the start of the exclusive stage is named, and that stays in the mempool
        self.before_naming = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(self.before_naming)
        assert 'scheme' not in node.getislocks([self.before_naming])[0]
        self.bump_mocktime(1)
        self.generateblock(node, node.getnewaddress(), [])
        self.test_locks_across_the_switch()

        self.log.info("From the cut a transaction gets a P-384 lock")
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT)
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        for other in self.nodes:
            [lock] = other.getislocks([txid])
            assert_equal(lock['scheme'], 'p384tvrf')
        cert = bytes.fromhex(lock['signature'])

        self.log.info("The lock's certificate verifies in Python against the quorum of its cycle")
        request_id, _ = self.lock_request(txid)
        signers = None
        for quorum_hash in quorums['llmq_p384_instantsend']:
            info = node.quorum('info', LLMQ_P384_INSTANTSEND, quorum_hash)
            sign_hash = hash256(bytes([LLMQ_P384_INSTANTSEND]) + ser_uint256(int(quorum_hash, 16)) + request_id +
                                ser_uint256(int(txid, 16)))
            shares = [p384.point_from_bytes(bytes.fromhex(m['pubKeyShare'])) for m in info['members']]
            parsed = tvrf.parse_certificate(cert)
            assert parsed is not None
            if all(tvrf.verify_partial(shares[i], sign_hash, e) for i, e in parsed[1].items()):
                signers = sorted(parsed[1])
        assert signers is not None
        assert_equal(len(signers), 3)
        assert node.verifyislock(request_id[::-1].hex(), txid, cert.hex())
        other_txid = node.sendtoaddress(node.getnewaddress(), 1)
        assert not node.verifyislock(request_id[::-1].hex(), other_txid, cert.hex())

        self.log.info("The BLS quorums no longer sign for a transaction")
        self.wait_for_instantlock(other_txid)
        other_request, outpoints = self.lock_request(other_txid)
        for mn in self.mninfo:
            mn_node = mn.get_node(self)
            assert mn_node.quorum("hasrecsig", LLMQ_P384_INSTANTSEND, other_request[::-1].hex(), other_txid)
            assert not mn_node.quorum("hasrecsig", LLMQ_TEST_DIP0024, other_request[::-1].hex(), other_txid)

        self.test_locks_from_a_peer()

        self.log.info("A locked transaction is mined and a ChainLock follows")
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(other_txid, True)['confirmations'], 1)
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
        assert_equal(node.getbestchainlock()['deciding'], 'p384tvrf')

    def test_locks_across_the_switch(self):
        """With a switch period of one block, as here, the block before the last names the start of
        the exclusive stage, and the last one makes it final. A transaction that was locked before
        the naming block and one that is locked after it both hold the lock of the P-384 quorum
        when the stage starts, on every node, and no node takes a transaction that spends their
        coins. (feature_llmq_p384_handover.py has the scenarios with nodes at different tips.)"""
        node = self.nodes[0]
        self.log.info("Locks across the switch: the P-384 quorums lock what the BLS quorums locked")
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT - 2)

        def stages(n):
            # (bls_instantsend_locks is where the node is, once it has been told of its tip)
            n.syncwithvalidationinterfacequeue()
            return n.getdeploymentinfo()['deployments']['p384tvrf']['stages']

        def scheme(n, txid):
            [held] = n.getislocks([txid])
            return None if held == "None" else held.get('scheme', 'bls')

        def empty_block():
            self.bump_mocktime(1)
            return self.generateblock(node, node.getnewaddress(), [])['hash']

        def conflicting(txid):
            spent = node.getrawtransaction(txid, True)['vin']
            value = sum(node.getrawtransaction(vin['txid'], True)['vout'][vin['vout']]['value'] for vin in spent)
            raw = node.createrawtransaction([{'txid': vin['txid'], 'vout': vin['vout']} for vin in spent], {node.getnewaddress(): value})
            return node.signrawtransactionwithwallet(raw)['hex']

        # (the test arrives at the naming block; the lock of before it is the one of run_test)
        assert_equal([stages(n)['bls_instantsend_locks'] for n in self.nodes], ["handover"] * len(self.nodes))
        assert_equal((stages(node)['exclusive_height'], stages(node)['exclusive_height_final']), (EXCLUSIVE_HEIGHT, False))
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        # locked by the BLS quorum, and then by the P-384 quorum with the BLS quorum's signature in the lock
        self.wait_until(lambda: all(scheme(n, locked) == 'p384tvrf' for n in self.nodes for locked in (txid, self.before_naming)), timeout=60)
        assert_equal(bytes.fromhex(node.getislocks([txid])[0]['hex'])[0], 3)

        last = empty_block()
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT - 1)
        # The BLS quorums stop signing here. The ChainLock of this block is not the cut, and
        # nothing new is locked until the cut
        self.wait_for_chainlocked_block_all_nodes(last)
        gap = node.sendtoaddress(node.getnewaddress(), 1)
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        time.sleep(2)
        assert_equal([stages(n)['bls_instantsend_locks'] for n in self.nodes], ["handover"] * len(self.nodes))
        assert_equal([scheme(n, gap) for n in self.nodes], [None] * len(self.nodes))
        # the cut: the ChainLock of the first block of the exclusive stage, a minute or more after the last one before it
        first = empty_block()
        assert_equal(node.getblockcount(), EXCLUSIVE_HEIGHT)
        self.wait_for_chainlocked_block_all_nodes(first)
        for n in self.nodes:
            self.wait_until(lambda: stages(n)['bls_instantsend_locks'] == "retired", timeout=20)
            assert_equal(stages(n)['exclusive_height_final'], True)
            for locked in (txid, self.before_naming):
                assert_equal(scheme(n, locked), 'p384tvrf')
                assert n.getrawtransaction(locked, True)['instantlock']
                assert_equal(n.testmempoolaccept([conflicting(locked)])[0]['allowed'], False)
        # what was sent in between is locked by the P-384 quorum alone
        self.wait_until(lambda: self.bump_mocktime(1) or all(scheme(n, gap) == 'p384tvrf' for n in self.nodes), timeout=60)
        assert_equal(bytes.fromhex(node.getislocks([gap])[0]['hex'])[0], 2)

    def test_locks_from_a_peer(self):
        node = self.nodes[0]
        target = self.nodes[1]
        connected = [n for i, n in enumerate(self.nodes) if i != 1]
        self.log.info("A node takes a P-384 lock from a peer only if its certificate verifies")
        self.isolate_node(1)
        target.setnetworkactive(True)
        forger = target.add_p2p_connection(P2PInterface())
        honest = target.add_p2p_connection(P2PInterface())

        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid, nodes=connected)
        genuine = bytes.fromhex(node.getislocks([txid])[0]['hex'])
        assert_equal(genuine[0], 2)
        # the target has the transaction but no lock
        target.sendrawtransaction(node.getrawtransaction(txid))
        assert_equal(target.getislocks([txid]), ["None"])

        # one bit of the certificate changed
        forged = genuine[:-1] + bytes([genuine[-1] ^ 1])
        forged_hash = hash256(forged)[::-1].hex()
        with target.assert_debug_log([f"txid={txid}, islock={forged_hash}: verification failed"], timeout=20):
            forger.send_message(msg_generic(b"isdlock", forged))
        assert_equal(target.getislocks([txid]), ["None"])

        # a BLS lock (version 1) for the same transaction is not looked at in the exclusive stage
        inputs = len(node.getrawtransaction(txid, True)['vin'])
        fixed = 1 + len(ser_compact_size(inputs)) + 36 * inputs + 32 + 32
        assert tvrf.parse_certificate(genuine[fixed:]) is not None
        bls_lock = bytes([1]) + genuine[1:fixed] + bytes(96)
        honest.send_message(msg_generic(b"isdlock", bls_lock))
        honest.sync_with_ping()
        assert honest.is_connected
        assert_equal(target.getislocks([txid]), ["None"])

        honest.send_message(msg_generic(b"isdlock", genuine))
        self.wait_until(lambda: target.getrawtransaction(txid, True)["instantlock"], timeout=20)
        assert_equal(target.getislocks([txid])[0]["hex"], genuine.hex())

        self.log.info("A peer's first bad certificate ends its turn: the others it sent are not verified")
        cycle_hash = genuine[fixed - 32:fixed]
        spammer = target.add_p2p_connection(P2PInterface())
        log_from = os.path.getsize(target.debug_log_path)
        for _ in range(20):
            spammer.send_message(msg_generic(b"isdlock", bytes([2]) + ser_compact_size(1) + random.randbytes(32) + bytes(4) +
                                             random.randbytes(32) + cycle_hash + genuine[fixed:]))
        if spammer.is_connected:
            spammer.sync_with_ping()
        # a lock from somebody else that arrives after them is verified after or with the last of them
        sentinel_txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(sentinel_txid, nodes=connected)
        target.sendrawtransaction(node.getrawtransaction(sentinel_txid))
        honest.send_message(msg_generic(b"isdlock", bytes.fromhex(node.getislocks([sentinel_txid])[0]['hex'])))
        self.wait_until(lambda: target.getrawtransaction(sentinel_txid, True)["instantlock"], timeout=20)
        with open(target.debug_log_path, encoding='utf-8') as log:
            log.seek(log_from)
            verified = sum(int(count) for count in re.findall(r"verified locks\. count=(\d+)", log.read()))
        # one against the quorums that sign and one against the ones before them, for each batch
        # that had any of them; the fifth such batch disconnects the peer. And the one of the other peer.
        assert 1 <= verified <= 11, f"{verified} certificates were verified for 20 forged locks and a genuine one"
        assert honest.is_connected

        self.log.info("Another valid lock of a locked transaction is dropped without being verified")

        def another_certificate(txid, genuine):
            """The members of the lock's quorum prove their shares again: a different certificate, equally valid"""
            request_id, outpoints = self.lock_request(txid)
            fixed = 1 + len(ser_compact_size(len(outpoints))) + 36 * len(outpoints) + 32 + 32
            variant = None
            for quorum_hash in node.quorum('list')['llmq_p384_instantsend']:
                sign_hash = hash256(bytes([LLMQ_P384_INSTANTSEND]) + ser_uint256(int(quorum_hash, 16)) + request_id +
                                    ser_uint256(int(txid, 16)))
                info = node.quorum('info', LLMQ_P384_INSTANTSEND, quorum_hash)
                pub_shares = [p384.point_from_bytes(bytes.fromhex(m['pubKeyShare'])) for m in info['members']]
                _, evals = tvrf.parse_certificate(genuine[fixed:])
                if not all(tvrf.verify_partial(pub_shares[i], sign_hash, e) for i, e in evals.items()):
                    continue
                secret = {}
                for mn in self.mninfo:
                    mn_info = mn.get_node(self).quorum('info', LLMQ_P384_INSTANTSEND, quorum_hash, True)
                    index = [m['proTxHash'] for m in mn_info['members']].index(mn.proTxHash)
                    secret[index] = int(mn_info['secretKeyShare'], 16)
                again = {i: tvrf.evaluate(secret[i], sign_hash, random.randrange(1, p384.N)) for i in evals}
                variant = genuine[:fixed] + tvrf.ser_certificate(len(info['members']), again)
            assert variant is not None and variant != genuine
            assert node.verifyislock(request_id[::-1].hex(), txid, variant[fixed:].hex())
            return variant

        def not_looked_at(variant):
            variant_hash = hash256(variant)[::-1].hex()
            with target.assert_debug_log([], unexpected_msgs=[f"islock={variant_hash}"]):
                honest.send_message(msg_generic(b"isdlock", variant))
                honest.sync_with_ping()
                self.bump_mocktime(1)
                honest.sync_with_ping()
            assert honest.is_connected

        not_looked_at(another_certificate(txid, genuine))
        assert_equal(target.getislocks([txid])[0]["hex"], genuine.hex())

        self.log.info("The same holds while the first lock waits for its transaction")
        waiting_txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(waiting_txid, nodes=connected)
        waiting_lock = bytes.fromhex(node.getislocks([waiting_txid])[0]['hex'])
        waiting_hash = hash256(waiting_lock)[::-1].hex()
        with target.assert_debug_log([f"islock={waiting_hash}"], timeout=20):
            honest.send_message(msg_generic(b"isdlock", waiting_lock))
            # verified: its certificate is this node's recovered signature for the request
            self.wait_until(lambda: target.quorum('hasrecsig', LLMQ_P384_INSTANTSEND,
                                                  self.lock_request(waiting_txid)[0][::-1].hex(), waiting_txid), timeout=20)
        assert waiting_txid not in target.getrawmempool()
        not_looked_at(another_certificate(waiting_txid, waiting_lock))
        # the transaction arrives, and the lock that waited is the one it gets
        target.sendrawtransaction(node.getrawtransaction(waiting_txid))
        self.wait_until(lambda: target.getrawtransaction(waiting_txid, True)["instantlock"], timeout=20)
        assert_equal(target.getislocks([waiting_txid])[0]["hex"], waiting_lock.hex())
        target.disconnect_p2ps()
        self.reconnect_isolated_node(1, 0)
        self.sync_mempools()


if __name__ == '__main__':
    LLMQP384InstantSendTest().main()
