#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The locks that a node keeps for its cut have a limit, and the limit does not cost the node a
lock that is valid (see feature_llmq_p384_handover.py for the rules).

A node before its cut keeps a lock of the P-384 quorums alone until it has cut: one for a
transaction, 1,024 at the most. Every one of them is a valid lock of a different transaction, so
what a peer can fill the room with are locks of transactions the node does not have. When there
is no room:

- a lock of a transaction that the node has takes the place of one whose transaction it does
  not have;
- a lock that finds no room is not one the node has: the next peer that announces it is asked
  for it.
"""

import time

from feature_llmq_p384_handover import ACTIVATION_HEIGHT, BLS_LOCKS_CUT_DELAY, E, SPORK_OFF, LLMQP384HandoverTest
from test_framework.messages import CInv, hash256, msg_generic, msg_inv
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal, softfork_active

MSG_ISDLOCK = 31
#: CInstantSendManager::MAX_PENDING_INSTANTSEND_LOCKS
ROOM = 1024


def lock_id(lock):
    return hash256(lock)[::-1].hex()


class LLMQP384LockRoomTest(LLMQP384HandoverTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def count_in_log(self, node, text, log_from):
        with open(node.debug_log_path, "rb") as log:
            log.seek(log_from)
            return log.read().count(text)

    def run_test(self):
        node = self.nodes[0]
        victim = self.nodes[1]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()

        count = ROOM + 3
        coins = []
        while len(coins) < count:
            outputs = {node.getnewaddress(): 1 for _ in range(min(500, count - len(coins)))}
            funding = node.sendmany("", outputs)
            coins += [(funding, out['n']) for out in node.getrawtransaction(funding, True)['vout'] if out['value'] == 1][:len(outputs)]
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 2)
        node.lockunspent(False, [{'txid': txid, 'vout': vout} for txid, vout in coins])
        # without ChainLocks the cut is eight blocks past block E - 1, a minute after it at the earliest
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF, self.nodes)
        self.to_height(E + 6, self.nodes)
        assert_equal([self.bls_locks(n) for n in self.nodes], ["handover"] * len(self.nodes))

        self.log.info("One node stays a block short of its cut; the others cut, and the P-384 quorums lock alone")
        self.isolate(1)
        connected = [n for n in self.nodes if n is not victim]
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        cut_block = self.empty_block(connected)
        self.wait_until(lambda: [self.bls_locks(n) for n in connected] == ["retired"] * len(connected), timeout=20)

        def spend(coin):
            raw = node.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {node.getnewaddress(): 0.999})
            return node.signrawtransactionwithwallet(raw)['hex']
        raws = [spend(coin) for coin in coins]
        locks = {}
        started = time.time()
        for at in range(0, count, 12):
            chunk = [node.sendrawtransaction(raw) for raw in raws[at:at + 12]]
            self.wait_for_p384_locks(chunk, [node], timeout=120)
            for txid in chunk:
                locks[txid] = self.lock_bytes(node, txid)
                assert_equal(locks[txid][0], 2)
        txids = list(locks)
        self.log.info(f"  {count} transactions are locked after {time.time() - started:.0f} s")

        self.log.info(f"A peer gives the node {ROOM} of the locks, of transactions it does not have: each is verified and kept for the cut")
        assert_equal(self.bls_locks(victim), "handover")
        filler = victim.add_p2p_connection(P2PInterface())
        log_from = victim.debug_log_size(mode="rb")
        kept = b"the lock of a P-384 quorum alone, before the cut: kept until then"
        for at in range(0, ROOM, 64):
            for txid in txids[at:min(at + 64, ROOM)]:
                filler.send_message(msg_generic(b"isdlock", locks[txid]))
            self.wait_until(lambda: self.count_in_log(victim, kept, log_from) >= min(at + 64, ROOM), timeout=120)
        assert filler.is_connected

        self.log.info("A lock that finds no room is not one the node has: the next peer that announces it is asked for it")
        refused = locks[txids[ROOM]]
        inv_hash = int(lock_id(refused), 16)
        others = [victim.add_p2p_connection(P2PInterface()) for _ in range(2)]
        # Three peers announce it. The first is asked. The others are known to have it and are
        # not asked while the first one's answer is awaited.
        filler.send_message(msg_inv([CInv(MSG_ISDLOCK, inv_hash)]))
        self.wait_asked(filler, inv_hash)
        for other in others:
            other.send_message(msg_inv([CInv(MSG_ISDLOCK, inv_hash)]))
            other.sync_with_ping()
            assert "getdata" not in other.last_message
        log_from = victim.debug_log_size(mode="rb")
        filler.send_message(msg_generic(b"isdlock", refused))
        self.wait_until(lambda: self.count_in_log(victim, f"islock={lock_id(refused)}: the lock of a P-384 quorum alone, before the cut: no room".encode(), log_from) == 1, timeout=30)
        self.wait_asked_after_the_next(others, inv_hash)
        honest = others[0]

        self.log.info("The lock of a transaction that the node has takes the place of one whose transaction it does not have")
        ours = txids[ROOM + 1]
        victim.sendrawtransaction(raws[ROOM + 1])
        log_from = victim.debug_log_size(mode="rb")
        honest.send_message(msg_generic(b"isdlock", locks[ours]))
        self.wait_until(lambda: self.count_in_log(victim, f"islock={lock_id(locks[ours])}: the lock of a P-384 quorum alone, before the cut: kept until then".encode(), log_from) == 1, timeout=30)
        assert_equal(self.scheme(victim, ours), None)

        self.log.info("The node's cut: it has the lock of its transaction, and takes the one that found no room from the peer it asked")
        assert_equal(victim.submitblock(node.getblock(cut_block, 0)), None)
        self.wait_until(lambda: self.bls_locks(victim) == "retired", timeout=20)
        self.wait_until(lambda: self.scheme(victim, ours) == 'p384tvrf', timeout=60)
        victim.sendrawtransaction(raws[ROOM])
        honest.send_message(msg_generic(b"isdlock", refused))
        self.wait_until(lambda: self.scheme(victim, txids[ROOM]) == 'p384tvrf', timeout=60)
        assert honest.is_connected and filler.is_connected


if __name__ == '__main__':
    LLMQP384LockRoomTest().main()
