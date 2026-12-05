#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl") and InstantSend.

An InstantSend lock is a BLS signature. From the height from which ChainLocks
are certificates no InstantSend lock is read: not to refuse a block, not for
the mempool, not by a masternode that judges a tip, and whatever SPORK_2 says.
What is asked is the height of the block that is judged, never when a node
heard of the lock:

- below the height InstantSend is what it was: a transaction is locked, a
  transaction and a block that conflict with a lock are refused;
- a block below the height is judged by a lock whenever the lock comes: a node
  that held the lock refuses it, and a node that built on it until its own tip
  was above the height takes it down when it hears of the lock;
- a node that holds a lock from below the height, and the locked transaction
  in its mempool, takes a block of that height with a conflicting transaction;
  a node that gets that block first and the lock afterwards keeps it, and
  once its ChainLock is a certificate a node takes no lock in;
- from the height a transaction is mined and its block attested as they come,
  nothing is locked, and RPC reports no InstantSend lock, of before or after;
- two locks that contradict each other, given to half of the nodes in one
  order and to the other half in the other with their transactions, split
  nobody: all take the same block, and it gets its certificate;
- a node that syncs the chain from its first block afterwards ends on it.
"""

from decimal import Decimal
from io import BytesIO
import time

from test_framework.authproxy import JSONRPCException
from test_framework.messages import CInv, hash256, msg_inv, msg_isdlock, tx_from_hex, uint256_from_str
from test_framework.p2p import P2PInterface
from test_framework.pqcl import PQCLTestFramework, ZERO_SIG
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    force_finish_mnsync,
    initialize_datadir,
)

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8
ACTIVATION = 400
ENFORCE_HEIGHT = 440
OFF = 4070908800
MSG_ISDLOCK = 31


class LockSender(P2PInterface):
    def __init__(self):
        super().__init__()
        self.locks = {}

    def send_isdlock(self, isdlock):
        lock_hash = uint256_from_str(hash256(isdlock.serialize()))
        self.locks[lock_hash] = isdlock
        self.send_message(msg_inv([CInv(MSG_ISDLOCK, lock_hash)]))

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.hash in self.locks:
                self.send_message(self.locks[inv.hash])


class PQCLInstantSendTest(PQCLTestFramework):
    CYCLE = CYCLE

    def set_test_params(self):
        # node 0: controller and miner. 4 masternodes. nodes 5, 6 and 7: plain full nodes.
        self.set_dash_test_params(8, 4)
        self.set_dash_llmq_test_params(4, 4)

    def setup_network(self):
        self.off_height = ENFORCE_HEIGHT
        self.chain_args = [f"-pqclactivationheight={ACTIVATION}",
                           f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}",
                           "-debug=pqcl", "-debug=chainlocks", "-debug=instantsend"]
        for args in self.extra_args:
            args.extend(self.chain_args)
        super().setup_network()

    def set_spork(self, name, value):
        self.nodes[0].sporkupdate(name, value)
        self.wait_for_sporks_same()

    def mine_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.mine(min(20, height - self.nodes[0].getblockcount()))

    def conflicting_pair(self, paid):
        """Two transactions that spend the same coins, neither of them sent anywhere. The first
        pays one coin to the wallet of `paid`."""
        node0 = self.nodes[0]
        first = self.create_raw_tx(node0, paid, 1, 1, 100)["hex"]
        second = self.create_raw_tx(node0, node0, 1, 1, 100)["hex"]
        assert_equal({(txin.prevout.hash, txin.prevout.n) for txin in tx_from_hex(first).vin},
                     {(txin.prevout.hash, txin.prevout.n) for txin in tx_from_hex(second).vin})
        return first, second

    def txid(self, raw):
        return hash256(bytes.fromhex(raw))[::-1].hex()

    def holds_lock(self, node, txid):
        return node.getislocks([txid])[0] != "None"

    def run_test(self):
        node0 = self.nodes[0]
        masternodes = {mn.nodeIdx for mn in self.mninfo}
        early, late, last = [node for node in self.nodes[1:] if node.index not in masternodes]
        hub = min(masternodes)
        for i in range(1, len(self.nodes)):
            if i != hub:
                self.connect_nodes(i, hub)
        self.fee_addr = node0.getnewaddress()
        for _ in range(8):
            node0.sendtoaddress(self.fee_addr, 1)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node0, 1)

        self.log.info("A quorum for InstantSend, and the chain to the stage of attestation keys")
        self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.set_spork("SPORK_2_INSTANTSEND_ENABLED", 0)
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", OFF)
        self.mine_cycle_quorum()
        self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", OFF)
        self.log.info(f"InstantSend quorum at height {node0.getblockcount()}")
        assert_greater_than(ACTIVATION, node0.getblockcount())
        self.mine_to(ACTIVATION)
        assert_equal(node0.pqcl("status")["stages"]["enforcementHeight"], ENFORCE_HEIGHT)
        for mn in self.mninfo:
            self.register_key(mn)
        self.mine_transactions()
        self.mine(2 * CYCLE)
        assert node0.pqcl("quorum")["valid"]

        self.log.info("Below the height InstantSend is what it was")
        self.mine_to(self.off_height - 10)
        locked_before = node0.sendtoaddress(node0.getnewaddress(), 1)
        self.wait_for_instantlock(locked_before)
        # Asked before the block: a node that is sent a transaction again just after the block
        # with it, and before it has gone through that block's transactions, drops the lock of
        # that transaction (the base client's, and no matter: the block is what counts then)
        for node in self.nodes:
            assert node.getrawtransaction(locked_before, True)["instantlock_internal"]
        mined_in = self.mine(1)[0]
        # Locked, it did not wait ten minutes for its block
        assert locked_before in node0.getblock(mined_in)["tx"]

        # A locked transaction that stays out of blocks (the miner is told to rank it last), and
        # two nodes that hear of neither the transaction nor its lock
        raw_locked, raw_conflicting = self.conflicting_pair(paid=early)
        locked, conflicting = self.txid(raw_locked), self.txid(raw_conflicting)
        without = [late, last]
        for node in without:
            self.isolate_node(node.index)
        holders = [node for node in self.nodes if node not in without]
        assert_equal(node0.sendrawtransaction(raw_locked), locked)
        node0.prioritisetransaction(locked, -100000000)
        self.wait_for_instantlock(locked, nodes=holders)
        assert all(self.holds_lock(node, locked) for node in holders)
        isdlock = msg_isdlock()
        isdlock.deserialize(BytesIO(bytes.fromhex(early.getislocks([locked])[0]["hex"])))
        for node in without:
            self.reconnect_isolated_node(node.index, hub)
        self.mine_to(self.off_height - 4)
        below = node0.getbestblockhash()
        assert locked in node0.getrawmempool()

        def wallet_view():
            balances = early.getbalances()["mine"]
            return early.gettransaction(locked)["trusted"], balances["trusted"], balances["untrusted_pending"]
        # The wallet that the locked transaction pays counts on it before it is in a block
        assert_equal(wallet_view(), (True, 1, 0))
        for node in without:
            assert not self.holds_lock(node, locked)
            assert locked not in node.getrawmempool()

        self.log.info("Below the height a transaction and a block that conflict with a lock are refused")
        for node in holders:
            assert_raises_rpc_error(-26, "tx-txlock-conflict", node.sendrawtransaction, raw_conflicting)
        # A node that knows of no lock takes the transaction, and mines it when it is ten
        # minutes old
        self.isolate_node(late.index)
        assert_equal(late.sendrawtransaction(raw_conflicting), conflicting)
        self.bump_mocktime(10 * 60 + 1)
        refused = self.generate(late, 1, sync_fun=self.no_op)[0]
        assert conflicting in late.getblock(refused)["tx"]
        assert_equal(late.getblockcount(), self.off_height - 3)
        assert_equal(early.submitblock(late.getblock(refused, 0)), "conflict-tx-lock")
        assert_equal(early.getbestblockhash(), below)

        self.log.info("A block below the height is judged by a lock whenever the lock comes, also to a node whose tip is above the height")
        # That node builds on the block until its own tip is above the height, and then hears
        # of the lock. What it does with the block is what a node does that held the lock first
        self.generate(late, 4, sync_fun=self.no_op)
        assert_equal(late.getblockcount(), self.off_height + 1)
        # Open to the test's own connection and to no node
        late.setnetworkactive(True)
        late_sender = late.add_p2p_connection(LockSender())
        late_sender.send_isdlock(isdlock)
        self.wait_until(lambda: late.getbestblockhash() == below, timeout=60)
        # With the transaction the lock is one that the node keeps, as the others do
        assert_equal(late.sendrawtransaction(raw_locked), locked)
        self.wait_until(lambda: self.holds_lock(late, locked), timeout=60)
        late.disconnect_p2ps()
        self.reconnect_isolated_node(late.index, hub)
        holders.append(late)

        self.log.info("For the block of the height no lock is read: by the mempool, by a miner and by every node that holds one")
        self.mine_to(self.off_height - 1)
        assert locked in node0.getrawmempool()
        for node in holders:
            # What a node holds is as it was. It is no longer read: RPC reports no lock, and what
            # keeps the other transaction out of the mempool is the one that is in it
            assert not self.holds_lock(node, locked)
            info = node.getrawtransaction(locked, True)
            assert not info["instantlock"] and not info["instantlock_internal"]
            assert_raises_rpc_error(-26, "txn-mempool-conflict", node.sendrawtransaction, raw_conflicting)
        # A payment that a lock held and no block has is one that the block of the height may
        # spend otherwise. The wallet that it pays counts on it no more than on any payment that
        # waits for its block, and not after a restart either
        assert_equal(wallet_view(), (False, 0, 1))
        self.restart_node(early.index)
        early.setmocktime(self.mocktime)
        force_finish_mnsync(early)
        self.wait_until(lambda: early.getrawmempool() == [locked])
        assert_equal(wallet_view(), (False, 0, 1))
        self.connect_nodes(early.index, hub)
        assert locked not in last.getrawmempool()
        self.isolate_node(last.index)
        assert_equal(last.sendrawtransaction(raw_conflicting), conflicting)
        # The transaction is seconds old and not locked: for this height a miner does not wait
        tip = self.generate(last, 1, sync_fun=self.no_op)[0]
        assert conflicting in last.getblock(tip)["tx"]
        assert_equal(last.getblockcount(), self.off_height)
        # The node that is given the block holds the lock from below the height, and the
        # transaction it locks
        assert_equal(early.submitblock(last.getblock(tip, 0)), None)

        self.log.info("A node that has the block and no certificate for it takes the lock in and keeps the block")
        # Open to the test's own connection and to no node: no certificate reaches it
        last.setnetworkactive(True)
        last_sender = last.add_p2p_connection(LockSender())
        with last.assert_debug_log([], unexpected_msgs=["invalidating block"]):
            with last.assert_debug_log(["received islock", "processing islock"], timeout=30):
                last_sender.send_isdlock(isdlock)
                last_sender.sync_with_ping()
            assert_raises_rpc_error(-25, "bad-txns-inputs-missingorspent", last.sendrawtransaction, raw_locked)
            self.bump_mocktime(1)
            last.syncwithvalidationinterfacequeue()
            time.sleep(1)
        assert_equal(last.getbestblockhash(), tip)
        assert not last.getblock(tip)["chainlock"]
        last.disconnect_p2ps()
        self.reconnect_isolated_node(last.index, hub)
        self.sync_blocks()
        assert_equal(node0.getbestblockhash(), tip)
        # The members hold the lock too, and attest the block as it comes: no clock moves by more
        # than a few seconds
        self.wait_for_cert(tip)
        self.wait_for_chainlocked_block_all_nodes(tip)
        for node in self.nodes:
            best = node.getbestchainlock()
            assert_equal((best["blockhash"], best["signature"]), (tip, ZERO_SIG))

        self.log.info("From the height nothing is locked, and RPC reports no lock of before either")
        fresh = node0.sendtoaddress(node0.getnewaddress(), 1)
        self.sync_mempools()
        # Not locked and not ten minutes old: the miner takes it all the same, the members attest
        # its block, and nobody signs a lock for it
        tip = self.generate(node0, 1, sync_fun=self.sync_blocks)[0]
        assert fresh in node0.getblock(tip)["tx"]
        self.wait_for_cert(tip)
        self.wait_for_chainlocked_block_all_nodes(tip)
        for node in self.nodes:
            for txid in (fresh, conflicting, locked_before):
                info = node.getrawtransaction(txid, True)
                # "instantlock" is true for a transaction in a ChainLocked block; the lock
                # itself is the other field
                assert not info["instantlock_internal"]
                assert info["chainlock"] and info["instantlock"]
            assert_raises_rpc_error(-5, "No such mempool or blockchain transaction", node.getrawtransaction, locked, True)

        self.log.info("A node whose ChainLock is a certificate takes no lock in")
        # A lock that no node has seen, signed by the quorum's members when they are asked to
        unseen = self.create_isdlock(node0.getrawtransaction(fresh))
        last_sender = last.add_p2p_connection(LockSender())
        with last.assert_debug_log([], unexpected_msgs=["received islock", "processing islock"]):
            last_sender.send_message(unseen)
            last_sender.sync_with_ping()
            self.bump_mocktime(1)
            last.syncwithvalidationinterfacequeue()
            time.sleep(1)
        last.disconnect_p2ps()
        assert_equal(last.getbestblockhash(), tip)

        self.log.info("Two locks that contradict each other, in one order to half of the nodes and in the other to the rest")
        # Whoever can sign for the InstantSend quorum can make two. Here its members are asked
        # for both by RPC: two transactions that share one coin and no more have different
        # lock requests, and the members sign each. Each half of the nodes gets one
        # transaction, its lock, the other lock and the other transaction, with the other
        # half off the network meanwhile.
        coins = [coin for coin in node0.listunspent() if coin["amount"] >= 1 and coin["confirmations"] > 6][:3]
        assert_equal(len(coins), 3)

        def spend(first, second):
            inputs = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in (first, second)]
            amount = first["amount"] + second["amount"] - Decimal("0.001")
            raw = node0.createrawtransaction(inputs, {node0.getnewaddress(): amount})
            return node0.signrawtransactionwithwallet(raw)["hex"]
        raw_one, raw_other = spend(coins[0], coins[1]), spend(coins[0], coins[2])
        lock_one, lock_other = self.create_isdlock(raw_one), self.create_isdlock(raw_other)
        masternode_nodes = [mn.get_node(self) for mn in self.mninfo]
        halves = ([node0, early] + masternode_nodes[:2], [late, last] + masternode_nodes[2:])
        orders = ((raw_one, lock_one, lock_other, raw_other), (raw_other, lock_other, lock_one, raw_one))
        for node in self.nodes:
            node.setnetworkactive(False)
        for half, (raw_first, lock_first, lock_second, raw_second) in zip(halves, orders):
            for node in half:
                node.setnetworkactive(True)
            for node in half:
                sender = node.add_p2p_connection(LockSender())
                try:
                    node.sendrawtransaction(raw_first)
                except JSONRPCException as e:
                    # A masternode has it from the other masternode of its half
                    assert "txn-already-in-mempool" in e.error["message"], e.error
                for lock in (lock_first, lock_second):
                    sender.send_isdlock(lock)
                    sender.sync_with_ping()
                    node.syncwithvalidationinterfacequeue()
                    self.bump_mocktime(1, nodes=[node])
                # Where locks are read, the lock that came later makes room for its transaction.
                # Here the one that is in the mempool stays
                assert_raises_rpc_error(-26, "txn-mempool-conflict", node.sendrawtransaction, raw_second)
                assert_equal(self.mempool(node), [self.txid(raw_first)])
                node.disconnect_p2ps()
            for node in half:
                node.setnetworkactive(False)
        for node in self.nodes:
            node.setnetworkactive(True)
            node.setmocktime(self.mocktime)
        for i in range(len(self.nodes)):
            # The masternodes look for each other by themselves, and a connection that one of
            # them makes at the moment the other does is closed again
            for _ in range(5):
                try:
                    if i != hub:
                        self.ensure_connected(i, hub)
                    break
                except AssertionError:
                    continue
        # A node of one half mines its transaction. Every node of the other half takes the block
        tip = self.generate(late, 1, sync_fun=self.sync_blocks)[0]
        assert self.txid(raw_other) in node0.getblock(tip)["tx"]
        self.wait_for_cert(tip)
        self.wait_for_chainlocked_block_all_nodes(tip)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)
            self.wait_until(lambda: self.mempool(node) == [])

        self.log.info("A node that syncs the chain from its first block afterwards ends on it")
        initialize_datadir(self.options.tmpdir, len(self.nodes), self.chain)
        self.add_nodes(1, extra_args=[self.extra_args[early.index]])
        new = self.nodes[-1]
        self.start_node(new.index)
        force_finish_mnsync(new)
        self.connect_nodes(new.index, hub)
        self.sync_blocks()
        new_sender = new.add_p2p_connection(LockSender())
        new_sender.send_isdlock(isdlock)
        new_sender.sync_with_ping()
        tip = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(tip)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)
            assert_greater_than(node.getrawtransaction(conflicting, True)["confirmations"], 2)
            assert not self.holds_lock(node, locked)


if __name__ == '__main__':
    PQCLInstantSendTest().main()
