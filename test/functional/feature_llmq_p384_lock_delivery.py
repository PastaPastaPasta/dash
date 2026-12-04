#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A peer cannot keep a valid InstantSend lock of a P-384 quorum from a node.

A peer's first certificate that fails ends its turn: nothing else is verified on its account.
That bounds what a peer gets verified. It must not decide whether the node gets a lock that is
valid: a lock left unverified for that reason is one the node does not have, the other peers
that announced it are still asked, and one that delivers it as well has it verified on its
own account.

A node talks to two test peers, one that delivers a genuine lock next to forged ones (a real
cycle, a valid layout, a certificate of another request) and one that only announces the
genuine lock and serves it when asked:

- the genuine lock alone (control);
- the genuine lock before the forged ones, and behind them;
- the honest peer is asked first and answers after the other peer's copies are queued.

In each the node installs the lock; the peer that sent forged locks is scored for each batch
and disconnected after the fifth.
"""
import random

from test_framework.messages import CInv, hash256, msg_generic, msg_inv, ser_compact_size
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, softfork_active

ACTIVATION_HEIGHT = 200
DKG_DELAY = 8
SIGNING_DELAY = 16
EXCLUSIVE_DELAY = 180
EXCLUSIVE_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
MSG_ISDLOCK = 31
FORGED = 40


class Server(P2PInterface):
    """Answers a getdata for the locks it holds, and remembers what it was asked."""
    def __init__(self):
        super().__init__()
        self.locks = {}
        self.asked = []
        self.answer = True

    def on_getdata(self, message):
        for inv in message.inv:
            self.asked.append(inv.hash)
            if self.answer and inv.hash in self.locks:
                self.send_message(msg_generic(b"isdlock", self.locks[inv.hash]))


class LLMQP384LockDeliveryTest(DashTestFramework):
    def set_test_params(self):
        self.set_dash_test_params(8, 4)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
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
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)
        # (eight blocks on the last one before the exclusive stage, and a minute: every node is
        # past its cut, with or without a ChainLock, and the P-384 quorums lock alone)
        while node.getblockcount() < EXCLUSIVE_HEIGHT + 7:
            self.bump_mocktime(1)
            self.generate(node, 1)

        def bls_locks(n):
            n.syncwithvalidationinterfacequeue()
            return n.getdeploymentinfo()['deployments']['p384tvrf']['stages']['bls_instantsend_locks']
        # A node that restarts inside the minute goes on with it: it saw the last block before
        # the stage arrive, so that its chain is eight blocks past it when it starts spares it nothing.
        restarted = self.nodes[2]
        assert_equal(bls_locks(restarted), "handover")
        self.restart_node(2)
        assert_equal(bls_locks(restarted), "handover")
        self.connect_nodes(2, 0)
        force_finish_mnsync(restarted)
        self.bump_mocktime(61)
        self.wait_until(lambda: bls_locks(restarted) == "retired", timeout=20)
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid)
        assert_equal(node.getislocks([txid])[0]['scheme'], 'p384tvrf')

        target = self.nodes[1]
        connected = [n for i, n in enumerate(self.nodes) if i != 1]
        self.isolate_node(1)
        target.setnetworkactive(True)

        def genuine_lock(with_transaction=True):
            txid = node.sendtoaddress(node.getnewaddress(), 1)
            self.wait_for_instantlock(txid, nodes=connected)
            lock = bytes.fromhex(node.getislocks([txid])[0]['hex'])
            assert_equal(lock[0], 2)
            if with_transaction:
                target.sendrawtransaction(node.getrawtransaction(txid))
            assert_equal(target.getislocks([txid]), ["None"])
            return txid, lock

        def forged_from(lock):
            fixed = 1 + 1 + 36 * lock[1] + 32 + 32  # (fewer than 253 inputs)
            cycle_hash = lock[fixed - 32:fixed]
            return bytes([2]) + ser_compact_size(1) + random.randbytes(32) + bytes(4) + random.randbytes(32) + cycle_hash + lock[fixed:]

        def h(lock):
            return int.from_bytes(hash256(lock), 'little')

        def installed(txid):
            def held():
                self.bump_mocktime(5)
                return target.getislocks([txid])[0] != "None"
            self.wait_until(held, timeout=60)

        self.log.info("Control: one peer delivers the genuine lock alone, another announces it after")
        attacker = target.add_p2p_connection(P2PInterface())
        honest = target.add_p2p_connection(Server())
        txid, lock = genuine_lock()
        honest.locks[h(lock)] = lock
        target.setinstantsendworkeractive(False)
        attacker.send_message(msg_generic(b"isdlock", lock))
        attacker.sync_with_ping()
        honest.send_message(msg_inv([CInv(MSG_ISDLOCK, h(lock))]))
        honest.sync_with_ping()
        target.setinstantsendworkeractive(True)
        installed(txid)
        assert attacker.is_connected

        self.log.info(f"A peer delivers the genuine lock next to {FORGED} forged ones; another peer announces the genuine lock after")
        asked = 0
        for run in range(5):
            txid, lock = genuine_lock()
            honest.locks[h(lock)] = lock
            assert attacker.is_connected
            target.setinstantsendworkeractive(False)
            # the genuine lock first, in the middle and last
            before = (0, FORGED // 2, FORGED, 1, FORGED - 1)[run]
            for _ in range(before):
                attacker.send_message(msg_generic(b"isdlock", forged_from(lock)))
            attacker.send_message(msg_generic(b"isdlock", lock))
            for _ in range(FORGED - before):
                attacker.send_message(msg_generic(b"isdlock", forged_from(lock)))
            attacker.sync_with_ping()
            honest.send_message(msg_inv([CInv(MSG_ISDLOCK, h(lock))]))
            honest.sync_with_ping()
            target.setinstantsendworkeractive(True)
            installed(txid)
            asked += h(lock) in honest.asked
        self.log.info(f"  installed five times out of five; the honest peer was asked for the lock in {asked}")
        # (behind forged locks the genuine one is dropped with them, and comes from the peer that announced it)
        assert asked >= 3, asked
        # scored for each batch with a lock that failed: gone with the fifth
        attacker.wait_for_disconnect()

        self.log.info("The honest peer is asked first, and answers after the other peer's copy and its forged locks are queued")
        txid, lock = genuine_lock()
        honest.locks[h(lock)] = lock
        attacker = target.add_p2p_connection(P2PInterface())
        target.setinstantsendworkeractive(False)
        honest.answer = False
        honest.send_message(msg_inv([CInv(MSG_ISDLOCK, h(lock))]))
        self.wait_until(lambda: h(lock) in honest.asked, timeout=30)
        for _ in range(FORGED // 2):
            attacker.send_message(msg_generic(b"isdlock", forged_from(lock)))
        attacker.send_message(msg_generic(b"isdlock", lock))
        for _ in range(FORGED // 2):
            attacker.send_message(msg_generic(b"isdlock", forged_from(lock)))
        attacker.sync_with_ping()
        honest.send_message(msg_generic(b"isdlock", lock))
        honest.sync_with_ping()
        honest.answer = True
        target.setinstantsendworkeractive(True)
        installed(txid)
        assert honest.is_connected

        self.log.info("A lock that was verified and waits for its transaction is on nobody's account when the transaction comes")
        txid, lock = genuine_lock(with_transaction=False)
        deliverer = target.add_p2p_connection(P2PInterface())
        with target.assert_debug_log([f"txid={txid}, islock={hash256(lock)[::-1].hex()}: processing islock"], timeout=30):
            deliverer.send_message(msg_generic(b"isdlock", lock))
        assert_equal(target.getislocks([txid]), ["None"])
        target.setinstantsendworkeractive(False)
        # the peer that delivered it sends forged locks, which wait with it once the transaction is there
        for _ in range(FORGED):
            deliverer.send_message(msg_generic(b"isdlock", forged_from(lock)))
        deliverer.sync_with_ping()
        target.sendrawtransaction(node.getrawtransaction(txid))
        target.setinstantsendworkeractive(True)
        installed(txid)

        self.log.info("The node holds the mempool to the lock, and joins the network again")
        spent = node.getrawtransaction(txid, True)['vin']
        value = sum(node.getrawtransaction(vin['txid'], True)['vout'][vin['vout']]['value'] for vin in spent)
        raw = node.createrawtransaction([{'txid': vin['txid'], 'vout': vin['vout']} for vin in spent], {node.getnewaddress(): value})
        double_spend = node.signrawtransactionwithwallet(raw)['hex']
        assert_equal(target.testmempoolaccept([double_spend])[0]['allowed'], False)
        target.disconnect_p2ps()
        self.reconnect_isolated_node(1, 0)
        self.sync_blocks()


if __name__ == '__main__':
    LLMQP384LockDeliveryTest().main()
