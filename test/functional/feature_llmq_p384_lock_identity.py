#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A lock of a P-384 quorum is not unique for its transaction: any threshold of valid
evaluations forms a certificate, every member recovers its own, and a lock that carries the BLS
quorum's signature can be cut down to the certificate alone, with another hash. So what a node
has is asked by transaction, never by the hash of one certificate:

- a node that held a lock of a transaction until a ChainLock took its place does not verify,
  keep or relay another valid lock of it, with or without the transaction index, before its cut
  or after it, and also when it has restarted and holds no ChainLock;
- a node that never held one does not verify a lock of a transaction it finds under a ChainLock;
- what is kept for the cut is one lock per transaction, and it goes when a lock of the
  transaction is installed: nothing of it is processed again at the cut;
- one peer has one lock of a transaction waiting to be verified.
"""

import itertools
import random
import time

from feature_llmq_p384_handover import ACTIVATION_HEIGHT, BLS_LOCKS_CUT_DELAY, E, NAMING, SPORK_OFF, LLMQP384HandoverTest
from test_framework.messages import CInv, hash256, msg_generic, msg_inv, msg_notfound, ser_compact_size
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal, force_finish_mnsync, softfork_active

MSG_ISDLOCK = 31
EVALUATION_BYTES = 113


class Peer(P2PInterface):
    """A peer that has nothing it is asked for and says so, as a node does. (A request that gets
    no answer is open until it runs out by the node's clock, which stands still in this test, and
    nobody else is asked meanwhile: so for a ChainLock that a node asks its peers for.)"""
    def on_getdata(self, message):
        self.send_message(msg_notfound(vec=message.inv))


class LockListener(Peer):
    def __init__(self):
        super().__init__()
        self.lock_invs = set()

    def on_inv(self, message):
        for inv in message.inv:
            if inv.type == MSG_ISDLOCK:
                self.lock_invs.add(inv.hash)


def split(lock):
    """The fields before the certificate, the quorum size, the evaluations by member, and what follows the certificate."""
    assert lock[0] in (2, 3) and lock[1] < 253
    fixed = 1 + 1 + 36 * lock[1] + 32 + 32
    size = lock[fixed]
    assert size < 253
    bitset_bytes = (size + 7) // 8
    bits = lock[fixed + 1:fixed + 1 + bitset_bytes]
    members = [i for i in range(size) if bits[i // 8] >> (i % 8) & 1]
    at = fixed + 1 + bitset_bytes
    evaluations = {m: lock[at + k * EVALUATION_BYTES:at + (k + 1) * EVALUATION_BYTES] for k, m in enumerate(members)}
    return lock[:fixed], size, evaluations, lock[at + len(members) * EVALUATION_BYTES:]


def build(head, size, evaluations, members):
    bits = bytearray((size + 7) // 8)
    for m in members:
        bits[m // 8] |= 1 << (m % 8)
    return head + ser_compact_size(size) + bytes(bits) + b"".join(evaluations[m] for m in sorted(members))


def lock_id(lock):
    return hash256(lock)[::-1].hex()


class LLMQP384LockIdentityTest(LLMQP384HandoverTest):
    def set_test_params(self):
        super().set_test_params()
        for args in self.extra_args:
            # (a coinbase names a new ChainLock of the P-384 quorums in every block, not once in a few)
            args.append("-p384clcoinbaseinterval=1")

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def chainlocked_block(self, nodes, empty=False):
        self.bump_mocktime(1)
        block_hash = self.empty_block(nodes) if empty else self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(nodes))[0]
        for n in nodes:
            self.wait_for_chainlocked_block(n, block_hash, timeout=60)
        return block_hash

    def not_looked_at(self, target, peer, lock, times=1):
        """The peer sends the lock; the node neither verifies nor keeps it."""
        with target.assert_debug_log([], unexpected_msgs=[f"islock={lock_id(lock)}: received islock", f"islock={lock_id(lock)}: processing islock",
                                                          "before the cut: kept until then"], timeout=2):
            for _ in range(times):
                peer.send_message(msg_generic(b"isdlock", lock))
            peer.sync_with_ping()
            for _ in range(3):
                self.bump_mocktime(1)
                time.sleep(0.5)
        assert peer.is_connected

    def run_test(self):
        node = self.nodes[0]
        target, pruned, down = self.nodes[1], self.nodes[2], self.nodes[3]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()
        self.bump_mocktime(10 * 60 + 1)
        while node.getblockcount() < NAMING + 1:
            self.chainlocked_block(self.nodes)
        assert_equal([self.bls_locks(n) for n in self.nodes], ["handover"] * len(self.nodes))

        self.log.info("In the handover four transactions get the lock with both signatures, and are mined under a ChainLock")
        txids = [node.sendtoaddress(node.getnewaddress(), 1) for _ in range(4)]
        self.wait_for_instantlock(*txids, timeout=120)
        self.wait_for_p384_locks(txids, self.nodes, timeout=120)
        both = [self.lock_bytes(node, txid) for txid in txids]
        assert all(lock[0] == 3 for lock in both)
        alone = [bytes([2]) + lock[1:-128] for lock in both]
        self.chainlocked_block(self.nodes)
        # (a node that goes on running finds a lock that a ChainLock removed in the caches of its
        # lock database for a while; one that has restarted has what is stored)
        self.restart_node(1)
        self.restart_node(2, extra_args=self.extra_args[2] + ["-txindex=0"])
        for i in (1, 2):
            self.connect_nodes(i, 0)
            force_finish_mnsync(self.nodes[i])
        self.sync_blocks()
        self.chainlocked_block(self.nodes)
        for n in (target, pruned):
            assert_equal(self.bls_locks(n), "handover")
            self.wait_until(lambda: all(n.getislocks([txid]) == ["None"] for txid in txids), timeout=20)

        self.log.info("  the certificate alone of each is another lock with another hash: a node that held the lock does not look at it, with the transaction index or without")
        for n in (target, pruned):
            peer = n.add_p2p_connection(Peer())
            for lock in alone:
                self.not_looked_at(n, peer, lock)
            peer.peer_disconnect()

        self.log.info("A lock whose BLS signature a node cannot judge is kept for the cut as its certificate, and stays wanted")
        self.isolate(1)
        connected = [n for n in self.nodes if n is not target]
        live, kept = [node.sendtoaddress(node.getnewaddress(), 1) for _ in range(2)]
        self.wait_for_instantlock(live, kept, nodes=connected, timeout=120)
        self.wait_for_p384_locks([live, kept], connected, timeout=120)
        live_both, kept_both = self.lock_bytes(node, live), self.lock_bytes(node, kept)
        live_alone = bytes([2]) + live_both[1:-128]
        for txid in (live, kept):
            target.sendrawtransaction(node.getrawtransaction(txid))

        def unjudged(lock):
            """The lock, naming a BLS cycle whose block the node does not have."""
            return lock[:-128] + random.randbytes(32) + lock[-96:]
        # (these three say nothing when they are asked: the step is about a request that runs out)
        peer = target.add_p2p_connection(P2PInterface())
        others = [target.add_p2p_connection(P2PInterface()) for _ in range(2)]
        first = unjudged(live_both)
        inv_hash = int(lock_id(first), 16)
        # Three peers announce it. The first is asked. The others are known to have it and are
        # not asked while the first one's answer is awaited.
        peer.send_message(msg_inv([CInv(MSG_ISDLOCK, inv_hash)]))
        self.wait_asked(peer, inv_hash)
        for other in others:
            other.send_message(msg_inv([CInv(MSG_ISDLOCK, inv_hash)]))
            other.sync_with_ping()
            assert "getdata" not in other.last_message
        with target.assert_debug_log([f"islock={lock_id(first)}: the BLS signature it carries cannot be judged",
                                      "the lock of a P-384 quorum alone, before the cut: kept until then"], timeout=30):
            peer.send_message(msg_generic(b"isdlock", first))
        peer.sync_with_ping()
        assert peer.is_connected
        assert_equal(self.scheme(target, live), None)
        # (the lock stays wanted: by the time another copy comes, this node may be able to judge it)
        self.wait_asked_after_the_next(others, inv_hash)
        self.log.info("  one is kept for a transaction; it goes when the lock with both signatures is installed")
        self.not_looked_at(target, peer, live_alone)
        peer.send_message(msg_generic(b"isdlock", live_both))
        self.wait_until(lambda: self.scheme(target, live) == 'p384tvrf', timeout=30)
        assert_equal(self.lock_bytes(target, live), live_both)
        with target.assert_debug_log(["the lock of a P-384 quorum alone, before the cut: kept until then"], timeout=30):
            peer.send_message(msg_generic(b"isdlock", unjudged(kept_both)))
        assert_equal(self.scheme(target, kept), None)
        peer.peer_disconnect()
        for other in others:
            other.peer_disconnect()

        self.log.info("The cut: nothing is processed again for a transaction whose lock was installed or went under a ChainLock, and no node announces the bare certificates")
        while node.getblockcount() < E - 1:
            self.chainlocked_block(connected, empty=True)
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        listeners = {n: n.add_p2p_connection(LockListener()) for n in (target, pruned)}
        with pruned.assert_debug_log(["the cut: 0 early P-384 locks are processed"], timeout=60):
            self.chainlocked_block(connected, empty=True)
        self.wait_until(lambda: [self.bls_locks(n) for n in connected] == ["retired"] * len(connected), timeout=20)
        # the next block's coinbase names the ChainLock of the first block of the exclusive stage
        self.chainlocked_block(connected, empty=True)
        assert_equal(node.getblockcount(), E + 1)

        self.log.info("  the node that was cut off has the blocks and no ChainLock: it reads the cut from the coinbase of its tip, a minute after it saw block E - 1")
        for height in range(target.getblockcount() + 1, E + 2):
            assert_equal(target.submitblock(node.getblock(node.getblockhash(height), 0)), None)
        time.sleep(2)
        assert_equal(self.bls_locks(target), "handover")
        with target.assert_debug_log(["the cut: 1 early P-384 locks are processed"], timeout=30):
            self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        self.wait_until(lambda: self.scheme(target, kept) == 'p384tvrf', timeout=30)
        assert_equal(self.lock_bytes(target, kept), bytes([2]) + kept_both[1:-128])
        for _ in range(3):
            self.bump_mocktime(1)
            time.sleep(0.5)
        for n in (target, pruned):
            listeners[n].sync_with_ping()
            assert not {int(lock_id(lock), 16) for lock in alone} & listeners[n].lock_invs
        self.rejoin(1)
        self.sync_blocks()

        self.log.info("After the cut the nodes hold different locks of one transaction, and more can be formed")
        self.chainlocked_block(self.nodes)
        for _ in range(6):
            txid = node.sendtoaddress(node.getnewaddress(), 1)
            self.wait_for_p384_locks([txid], self.nodes, timeout=60)
            held = {self.lock_bytes(n, txid) for n in self.nodes}
            assert all(lock[0] == 2 for lock in held)
            union = {}
            for lock in held:
                head, size, evaluations, tail = split(lock)
                assert_equal(tail, b"")
                union.update(evaluations)
            threshold = len(evaluations)
            formed = {build(head, size, union, members) for members in itertools.combinations(sorted(union), threshold)}
            if len(formed) >= 3:
                break
        assert len(formed) >= 3, "the members made one certificate six times over"
        self.log.info(f"  {len(held)} are held by the {len(self.nodes)} nodes, {len(formed)} can be formed from the evaluations in them")
        target_own = self.lock_bytes(target, txid)
        others = sorted(formed - {target_own})

        self.log.info("The transaction is mined under a ChainLock; three nodes restart, one without the transaction index, one stays without peers")
        self.chainlocked_block(self.nodes)
        self.restart_node(1)
        self.restart_node(2, extra_args=self.extra_args[2] + ["-txindex=0"])
        self.restart_node(3)
        for i in (1, 2):
            self.connect_nodes(i, 0)
            force_finish_mnsync(self.nodes[i])
        self.sync_blocks([n for n in self.nodes if n is not down])
        self.chainlocked_block([n for n in self.nodes if n is not down])
        for n in (target, pruned, down):
            self.wait_until(lambda: n.getislocks([txid]) == ["None"], timeout=20)
        # (it has restarted and nobody has told it of a ChainLock)
        assert_equal(down.getblockcount(), node.getblockcount() - 1)
        assert_equal(self.bls_locks(down), "retired")

        self.log.info("  another valid lock of it, twenty times from one peer: not verified once")
        peer = target.add_p2p_connection(Peer())
        self.not_looked_at(target, peer, others[0], times=20)
        self.log.info("  without the transaction index: neither kept nor announced")
        watch = pruned.add_p2p_connection(LockListener())
        peer = pruned.add_p2p_connection(Peer())
        self.not_looked_at(pruned, peer, others[1])
        self.log.info("  on the node that holds no ChainLock: not installed, and the wallet is not told of a lock")
        peer = down.add_p2p_connection(Peer())
        with down.assert_debug_log([], unexpected_msgs=["notify about lock"], timeout=2):
            self.not_looked_at(down, peer, others[0])
        assert_equal(down.getislocks([txid]), ["None"])
        for _ in range(3):
            self.bump_mocktime(1)
            time.sleep(0.5)
        watch.sync_with_ping()
        assert int(lock_id(others[1]), 16) not in watch.lock_invs

        self.log.info("A node that never held a lock of it finds the transaction under a ChainLock that its tip proves, and does not verify one either")
        self.rejoin(3)
        self.sync_blocks()
        self.chainlocked_block(self.nodes)
        self.restart_node(3, extra_args=self.extra_args[3] + ["-reindex-chainstate"])
        self.wait_until(lambda: down.getblockcount() == node.getblockcount(), timeout=300)
        # (the transaction index has caught up)
        self.wait_until(lambda: self.known(down, txid), timeout=60)
        peer = down.add_p2p_connection(Peer())
        with down.assert_debug_log([], unexpected_msgs=["verified locks. count=1", "notify about lock"], timeout=3):
            peer.send_message(msg_generic(b"isdlock", others[0]))
            peer.sync_with_ping()
            for _ in range(3):
                self.bump_mocktime(1)
                time.sleep(0.5)
        assert_equal(down.getislocks([txid]), ["None"])

        self.log.info("One peer has one lock of a transaction waiting to be verified, another peer has its own")
        self.rejoin(3)
        self.sync_blocks()
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        self.chainlocked_block(self.nodes)
        self.wait_until(lambda: self.bls_locks(down) == "retired", timeout=20)
        self.isolate(1)
        connected = [n for n in self.nodes if n is not target]
        waiting = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_p384_locks([waiting], connected, timeout=60)
        genuine = self.lock_bytes(node, waiting)
        head, size, evaluations, _ = split(genuine)
        members = sorted(evaluations)
        # certificates that fail: the last byte of one evaluation is another
        failing = [build(head, size, {**evaluations, members[0]: evaluations[members[0]][:-1] + bytes([last])}, members)
                   for last in range(40) if last != evaluations[members[0]][-1]]
        target.sendrawtransaction(node.getrawtransaction(waiting))
        forger = target.add_p2p_connection(Peer())
        honest = target.add_p2p_connection(Peer())
        log_from = target.debug_log_size(mode="rb")
        forger.send_raw_message(b"".join(forger.build_message(msg_generic(b"isdlock", lock)) for lock in failing))
        honest.send_message(msg_generic(b"isdlock", genuine))
        self.wait_until(lambda: self.scheme(target, waiting) == 'p384tvrf', timeout=30)
        assert honest.is_connected
        forger.wait_for_disconnect() if not forger.is_connected else forger.sync_with_ping()
        with open(target.debug_log_path, "rb") as log:
            log.seek(log_from)
            text = log.read().decode('utf8', errors='replace')
        queued = sum(f"islock={lock_id(lock)}: received islock" in text for lock in failing)
        self.log.info(f"  of {len(failing)} locks of one transaction from one peer, {queued} waited to be verified")
        # (one at a time: the next is taken when the one before has been looked at, and the
        # fifth that fails disconnects the peer)
        assert 1 <= queued <= 5, queued
        assert_equal(self.lock_bytes(target, waiting), genuine)

if __name__ == '__main__':
    LLMQP384LockIdentityTest().main()
