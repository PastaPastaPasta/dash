#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend locks across the start of the exclusive stage of the p384tvrf deployment.

From the first block of that stage (height E) no lock of a BLS quorum counts. E is named a
switch period ahead by the block N = E - period - 1 and is final with block E - 1. Three
properties must hold across it:

  P1  whether a block is valid does not depend on a lock that one node holds and another, a few
      blocks ahead or behind, never will;
  P2  whoever was shown a lock and acted on it does not lose the payment to an attack cheaper
      than today's, at a height the attacker knows in advance (a miner that withholds blocks
      included);
  P3  nothing a BLS quorum signs once the chain has reached E - 1 binds anybody.

So the P-384 locks exist before the BLS locks go. From N the P-384 quorums lock every
transaction that holds a BLS lock, the ones that were locked before N a few at a time; every
node takes such a lock at whatever tip it is; a transaction is reported as locked only with the
lock that still binds at E; and a BLS lock binds a block by the block's own place in its chain.

The scenarios, with real quorums and nodes at different tips, on one chain (period 6):

- a transaction that was mined under a BLS lock while ChainLocks stalled, ten blocks below E;
- transactions locked before N and still in the mempool at N (--backlog of them);
- a transaction locked between N and E, and two nodes that are three and thirty blocks behind
  when its P-384 lock is made;
- a miner that withholds E - 1 and E with a double spend of a locked transaction;
- a node that holds only the BLS lock of a transaction when it is offered a competing E - 1,
  across a reorganisation back over E - 1, and with the lock that binds at E arriving late.

Every one of them ends with every node on one chain and the payment intact.
"""

import time

from test_framework.messages import hash256, msg_generic, ser_compact_size, ser_string, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, force_finish_mnsync, softfork_active

ACTIVATION_HEIGHT = 200
DKG_DELAY = 8
SIGNING_DELAY = 16
EXCLUSIVE_DELAY = 180
PERIOD = 6
E = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
NAMING = E - PERIOD - 1
LLMQ_TEST_DIP0024 = 103
LLMQ_P384_INSTANTSEND = 121
SPORK_OFF = 4070908800


class LLMQP384HandoverTest(DashTestFramework):
    def set_test_params(self):
        # node 0 has the wallet, nodes 1-3 are plain nodes, nodes 4-7 are masternodes
        self.set_dash_test_params(8, 4)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            # the exclusive stage starts only on a chain where v24 is active
            args.append("-vbparams=v24:0:999999999999:200:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:{PERIOD}:0:0")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--backlog", dest="backlog", type=int, default=150,
                            help="How many transactions hold a BLS lock in the mempool when the start of the exclusive stage is named")

    # ---- helpers ----

    def bls_locks(self, node):
        return node.getdeploymentinfo()['deployments']['p384tvrf']['stages']['bls_instantsend_locks']

    def scheme(self, node, txid):
        """Which quorum's lock the node holds for the transaction: None, 'bls' or 'p384tvrf'."""
        [lock] = node.getislocks([txid])
        return None if lock == "None" else lock.get('scheme', 'bls')

    def reported_locked(self, node, txid):
        return node.getrawtransaction(txid, True)['instantlock']

    def conflicting(self, txid):
        """Another transaction that spends the same inputs (without a fee: generateblock pays the
        masternode from a template that does not know the transaction)."""
        node = self.nodes[0]
        spent = node.getrawtransaction(txid, True)['vin']
        value = sum(node.getrawtransaction(vin['txid'], True)['vout'][vin['vout']]['value'] for vin in spent)
        raw = node.createrawtransaction([{'txid': vin['txid'], 'vout': vin['vout']} for vin in spent], {node.getnewaddress(): value})
        return node.signrawtransactionwithwallet(raw)['hex']

    def empty_block(self, nodes, miner=None):
        """A block without the transactions of the mempool, on the nodes that are connected."""
        miner = miner or self.nodes[0]
        self.bump_mocktime(1)
        return self.generateblock(miner, self.nodes[0].getnewaddress(), [], sync_fun=lambda: self.sync_blocks(nodes))['hash']

    def to_height(self, height, nodes):
        while self.nodes[0].getblockcount() < height:
            self.empty_block(nodes)
        assert_equal(self.nodes[0].getblockcount(), height)

    def bls_lock_bytes(self, txid, p384_lock):
        """The lock of the BLS quorum on a transaction that holds the P-384 quorum's by now: its
        fields, with the BLS quorum's recovered signature for the lock's request."""
        tx = tx_from_hex(self.nodes[0].getrawtransaction(txid))
        request = ser_string(b"islock") + ser_compact_size(len(tx.vin)) + b''.join(txin.prevout.serialize() for txin in tx.vin)
        request_id = hash256(request)[::-1].hex()
        fixed = 1 + len(ser_compact_size(len(tx.vin))) + 36 * len(tx.vin) + 32 + 32
        recsig = self.mninfo[0].get_node(self).quorum("getrecsig", LLMQ_TEST_DIP0024, request_id, txid)
        return bytes([1]) + p384_lock[1:fixed] + bytes.fromhex(recsig['sig'])

    def offer(self, node, txid, lock):
        """A peer gives the node a lock and its transaction. (A lock that comes first waits for its
        transaction, which then takes the place of whatever spends its coins in the mempool.)"""
        raw = self.nodes[0].getrawtransaction(txid)
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_message(msg_generic(b"isdlock", lock))
        peer.sync_with_ping()

        def has_transaction():
            if txid in node.getrawmempool():
                return True
            try:
                node.sendrawtransaction(raw)
            except Exception:
                # in a block of this node's chain already, or its coins are spent in one
                return node.getrawtransaction(txid, True).get('confirmations', 0) > 0 if self.known(node, txid) else False
            return True
        self.wait_until(has_transaction, timeout=30)
        return peer

    def known_block(self, node, block_hash):
        try:
            node.getblockheader(block_hash)
            return True
        except Exception:
            return False

    def known(self, node, txid):
        try:
            node.getrawtransaction(txid)
            return True
        except Exception:
            return False

    def wait_for_p384_locks(self, txids, nodes, timeout):
        """Until every node holds the lock of the P-384 quorum on every transaction. Returns the seconds it took."""
        start = time.time()
        missing = {i: set(txids) for i in range(len(nodes))}

        def all_locked():
            self.bump_mocktime(1)
            for i, node in enumerate(nodes):
                left = sorted(missing[i])
                for at in range(0, len(left), 100):
                    for txid, lock in zip(left[at:at + 100], node.getislocks(left[at:at + 100])):
                        if lock != "None" and lock.get('scheme') == 'p384tvrf':
                            missing[i].discard(txid)
            return not any(missing.values())
        self.wait_until(all_locked, timeout=timeout, sleep=0.5)
        return time.time() - start

    def set_spork(self, name, value, nodes):
        self.nodes[0].sporkupdate(name, value)

        def same():
            self.bump_mocktime(1, update_schedulers=False)
            return all(n.spork('show')[name] == value for n in nodes)
        self.wait_until(same, timeout=30)

    def isolate(self, *indexes):
        for i in indexes:
            self.isolate_node(i)
            # no peers of its own choice, but the test's peers can connect
            self.nodes[i].setnetworkactive(True)

    def rejoin(self, *indexes):
        for i in indexes:
            self.nodes[i].disconnect_p2ps()
            self.connect_nodes(i, 0)
            # A node that was without peers for long has started its sync again, and until
            # that is done it does not look at the transactions of the blocks it connects
            force_finish_mnsync(self.nodes[i])

    def killed_while_connecting(self, index, connect, connected, check, back=None, rounds=3):
        """The node is killed right after it was given a block, several times over: after each
        start it holds what a node at its tip holds. `connect` gives it the block, `connected`
        says whether its tip is that block, `check` looks at it there, and `back` takes the block
        away again for the next round."""
        victim = self.nodes[index]
        # (A node that has never been stopped has written neither its chain state nor the sporks
        # it was sent, and has none to come back to, on any build.)
        self.restart_node(index)
        force_finish_mnsync(victim)
        for attempt in range(rounds):
            connect(attempt)
            victim.kill_process()
            self.start_node(index)
            force_finish_mnsync(victim)
            if not connected():
                # it went down before the block was written, or connects it again now
                connect(attempt)
            self.wait_until(connected, timeout=30)
            check()
            if back is not None and attempt + 1 < rounds:
                back()

    # ---- the test ----

    def run_test(self):
        node = self.nodes[0]
        plain = [self.nodes[1], self.nodes[2], self.nodes[3]]
        masternodes = [mn.get_node(self) for mn in self.mninfo]
        network = [node] + masternodes
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        assert softfork_active(node, 'p384tvrf')
        self.mine_cycle_quorum()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF)
        self.wait_for_sporks_same()

        # coins for the transactions that wait in the mempool at the naming block
        backlog = self.options.backlog
        coins = []
        while len(coins) < backlog + 3:
            outputs = {node.getnewaddress(): 1 for _ in range(min(500, backlog + 3 - len(coins)))}
            funding = node.sendmany("", outputs)
            vouts = node.getrawtransaction(funding, True)['vout']
            coins += [(funding, out['n']) for out in vouts if out['value'] == 1][:len(outputs)]
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 2)
        # (kept from the wallet's own choice of coins)
        node.lockunspent(False, [{'txid': txid, 'vout': vout} for txid, vout in coins])
        assert node.getblockcount() < E - 35, node.getblockcount()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        self.log.info("One node stays thirty blocks behind, one three")
        self.to_height(E - 35, self.nodes)
        thirty_behind = plain[2]
        self.isolate(3)
        connected = [n for n in self.nodes if n is not thirty_behind]

        self.log.info("ChainLocks stall, and a transaction is mined under its BLS lock ten blocks below the switch")
        self.to_height(E - 11, connected)
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", 1, connected)
        deep = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(deep, nodes=connected)
        self.bump_mocktime(1)
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(connected))
        assert_equal(node.getblockcount(), E - 10)
        assert_equal(node.getrawtransaction(deep, True)['confirmations'], 1)
        self.to_height(NAMING - 1, connected)
        three_behind = plain[1]
        self.isolate(2)
        connected = [n for n in connected if n is not three_behind]
        assert_equal([self.bls_locks(n) for n in connected], ["binding"] * len(connected))

        def spend(coin):
            raw = node.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {node.getnewaddress(): 0.999})
            return node.sendrawtransaction(node.signrawtransactionwithwallet(raw)['hex'])

        self.log.info(f"{backlog} transactions get a BLS lock before the block that names the start of the exclusive stage")
        # (a few at a time: a member keeps a limited number of signing sessions per peer, and what
        # goes beyond is dropped, for the BLS quorum as for any)
        waiting = []
        for at in range(3, len(coins), 20):
            chunk = [spend(coin) for coin in coins[at:at + 20]]
            self.wait_for_instantlock(*chunk, nodes=connected, timeout=120)
            waiting += chunk
        for n in (node, plain[0], masternodes[0]):
            assert_equal({self.scheme(n, txid) for txid in waiting[:3] + [deep]}, {'bls'})
            assert self.reported_locked(n, waiting[0])

        self.log.info("The naming block: BLS locks still bind, and the P-384 quorums lock what holds one")
        self.empty_block(connected)
        assert_equal(node.getblockcount(), NAMING)
        assert_equal([self.bls_locks(n) for n in connected], ["handover"] * len(connected))
        stages = node.getdeploymentinfo()['deployments']['p384tvrf']['stages']
        assert_equal((stages['exclusive_height'], stages['exclusive_height_final']), (E, False))
        took = self.wait_for_p384_locks(waiting + [deep], connected, timeout=120 + 6 * backlog)
        self.log.info(f"  all {backlog + 1} hold the lock of the P-384 quorum on every node after {took:.0f} s")
        # No member was sent more sessions of the P-384 quorum than it keeps for one peer. (The test
        # sent its transactions in one burst before, and the BLS quorum's sessions for them may
        # have gone over that limit, as they do on any node today.)
        for mn_node in masternodes:
            with open(mn_node.debug_log_path, encoding='utf8') as log:
                dropped = [line for line in log if "too many sessions" in line and f"llmqType={LLMQ_P384_INSTANTSEND}" in line]
            assert_equal(dropped, [])
        for n in (node, plain[0]):
            assert self.reported_locked(n, waiting[0])
            assert_equal(n.testmempoolaccept([self.conflicting(waiting[0])])[0]['allowed'], False)

        self.log.info("A transaction sent now is locked by both, and reported as locked with the lock that binds at the switch")
        self.to_height(NAMING + 2, connected)
        # (it spends a coin that every node knows, also the ones that are behind)
        between = spend(coins[2])
        self.wait_for_instantlock(between, nodes=connected)
        for n in connected:
            assert_equal(self.scheme(n, between), 'p384tvrf')
        between_lock = bytes.fromhex(node.getislocks([between])[0]['hex'])
        assert_equal(between_lock[0], 2)

        self.log.info("  the nodes that are behind take that lock at their tips and hold it when they have caught up")
        blocks = {}
        for height in range(E - 34, node.getblockcount() + 1):
            blocks[height] = node.getblock(node.getblockhash(height), 0)
        for behind, tip in ((three_behind, NAMING - 1), (thirty_behind, E - 35)):
            assert_equal(behind.getblockcount(), tip)
            assert_equal(self.bls_locks(behind), "binding")
            self.offer(behind, between, between_lock)
            self.wait_until(lambda: self.scheme(behind, between) == 'p384tvrf', timeout=30)
            if behind is three_behind:
                self.log.info("  one of them is killed while it connects the naming block, three times over")
                naming_hash = node.getblockhash(NAMING)

                def connect_naming(attempt):
                    if attempt == 0 or naming_hash not in [t['hash'] for t in behind.getchaintips()]:
                        behind.submitblock(blocks[NAMING])
                    else:
                        behind.reconsiderblock(naming_hash)

                def at_naming():
                    assert_equal(self.bls_locks(behind), "handover")
                    assert_equal((self.scheme(behind, between), self.scheme(behind, deep)), ('p384tvrf', 'bls'))

                def before_naming():
                    behind.invalidateblock(naming_hash)
                    assert_equal((behind.getblockcount(), self.bls_locks(behind)), (NAMING - 1, "binding"))
                    assert_equal((self.scheme(behind, between), self.scheme(behind, deep)), ('p384tvrf', 'bls'))
                self.killed_while_connecting(2, connect_naming, lambda: behind.getbestblockhash() == naming_hash, at_naming, before_naming)
                behind.disconnect_p2ps()
                tip = NAMING
            for height in range(tip + 1, node.getblockcount() + 1):
                assert_equal(behind.submitblock(blocks[height]), None)
            assert_equal(behind.getbestblockhash(), node.getbestblockhash())
            assert_equal(self.scheme(behind, between), 'p384tvrf')
            assert self.reported_locked(behind, between)
        double_spend = self.conflicting(between)
        for n in (node, three_behind, thirty_behind, masternodes[0]):
            assert_equal(n.testmempoolaccept([double_spend])[0]['allowed'], False)
        self.rejoin(2, 3)
        connected = list(self.nodes)
        self.sync_blocks()

        self.log.info("At E - 2 a payment is made and locked; a miner holds back E - 1 and E with a double spend of it")
        self.to_height(E - 2, connected)
        holder, competitor, miner = plain
        self.isolate(1, 2, 3)
        # (each spends a coin of its own that every node knows)
        paid, other = spend(coins[0]), spend(coins[1])
        self.wait_for_instantlock(paid, other, nodes=network)
        for n in network:
            assert_equal((self.scheme(n, paid), self.scheme(n, other)), ('p384tvrf', 'p384tvrf'))
        paid_lock = bytes.fromhex(node.getislocks([paid])[0]['hex'])
        other_lock = bytes.fromhex(node.getislocks([other])[0]['hex'])
        withheld = [self.generateblock(miner, node.getnewaddress(), txs, sync_fun=self.no_op)['hash'] for txs in ([], [self.conflicting(paid)])]
        assert_equal(miner.getblockcount(), E)
        withheld = [miner.getblock(block_hash, 0) for block_hash in withheld]
        # released together: the first is as good as any block, the second spends what is locked
        assert_equal(node.submitblock(withheld[0]), None)
        assert_equal(node.submitblock(withheld[1]), 'conflict-tx-lock')
        self.sync_blocks(network)
        last = node.getbestblockhash()
        assert_equal(node.getblockcount(), E - 1)
        for n in network:
            assert_equal(self.bls_locks(n), "retired")
            assert paid in n.getrawmempool()
            assert self.reported_locked(n, paid)
        assert_equal(node.gettransaction(paid)['confirmations'], 0)
        assert node.gettransaction(paid)['instantlock']

        self.log.info("A node that holds only the BLS lock of a transaction is offered a competing E - 1 that spends its coins")
        assert_equal(holder.getblockcount(), E - 2)
        assert_equal(self.bls_locks(holder), "handover")
        self.offer(holder, other, self.bls_lock_bytes(other, other_lock))
        self.wait_until(lambda: self.scheme(holder, other) == 'bls', timeout=30)
        # held to it, and not told that the transaction is locked: that takes the lock that binds at E
        assert not self.reported_locked(holder, other)
        competing = [self.generateblock(competitor, node.getnewaddress(), txs, sync_fun=self.no_op)['hash'] for txs in ([self.conflicting(other)], [])]
        competing_hex = [competitor.getblock(block_hash, 0) for block_hash in competing]
        assert_equal(holder.submitblock(competing_hex[0]), 'conflict-tx-lock')
        assert_equal(holder.getblockcount(), E - 2)

        def status(n, block_hash):
            return next((tip['status'] for tip in n.getchaintips() if tip['hash'] == block_hash), None)
        assert_equal(status(holder, competing[0]), 'invalid')

        self.log.info("  with the network's E - 1 that lock is gone, as on a node that was past E - 1 when it was made, and the block that was refused for it is a block like any other")
        self.log.info("  (the node is killed while it connects that block, three times over)")

        def connect_last(attempt):
            if attempt == 0 or last not in [t['hash'] for t in holder.getchaintips()]:
                holder.submitblock(withheld[0])
            else:
                holder.reconsiderblock(last)

        def at_a_last_block():
            # (A node that starts has no failed blocks and does not hold blocks to locks until it
            # is synced, with or without this deployment: it comes up on either of the two blocks.)
            return holder.getblockcount() == E - 1

        def past_the_handover():
            assert_equal(self.bls_locks(holder), "retired")
            assert_equal(self.scheme(holder, other), None)
            self.wait_until(lambda: status(holder, competing[0]) in ('valid-fork', 'valid-headers', 'active'), timeout=20)

        def before_the_last_block():
            for block_hash in (last, competing[0]):
                # (a block that it was given just before it was killed may be unknown to it)
                if self.known_block(holder, block_hash):
                    holder.invalidateblock(block_hash)
            assert_equal((holder.getblockcount(), self.bls_locks(holder)), (E - 2, "handover"))
            # the lock comes again, and the competing block is refused for it again
            self.offer(holder, other, self.bls_lock_bytes(other, other_lock))
            self.wait_until(lambda: self.scheme(holder, other) == 'bls', timeout=30)
            holder.disconnect_p2ps()
            holder.reconsiderblock(competing[0])
            assert_equal((holder.getblockcount(), status(holder, competing[0])), (E - 2, 'invalid'))
        self.killed_while_connecting(1, connect_last, at_a_last_block, past_the_handover, before_the_last_block)
        if holder.getbestblockhash() != last:
            # back on the network's block, with the other one as good as it
            if not self.known_block(holder, last):
                holder.submitblock(withheld[0])
            holder.preciousblock(last)
        assert_equal(holder.getbestblockhash(), last)
        assert_equal(self.bls_locks(holder), "retired")
        self.wait_until(lambda: status(holder, competing[0]) in ('valid-fork', 'valid-headers'), timeout=20)
        # (the node stays on the chain it is on: the block that it had refused does not come first again)
        assert_equal(holder.getbestblockhash(), last)
        assert_equal(self.scheme(holder, other), None)

        self.log.info("  it follows the longer competing chain, as the node that never saw a lock does, until the lock that binds at E comes")
        assert_equal(holder.submitblock(competing_hex[1]), None)
        assert_equal(holder.getbestblockhash(), competing[1])
        for n, txid, lock in ((holder, other, other_lock), (competitor, other, other_lock), (miner, paid, paid_lock)):
            self.offer(n, txid, lock)
            self.wait_until(lambda: self.scheme(n, txid) == 'p384tvrf', timeout=30)
        # The block that spends the locked coins is disconnected. (As ever, a lock that came before
        # its transaction leaves the choice of the next chain to the next block; here the node is asked.)
        self.wait_until(lambda: miner.getbestblockhash() == last, timeout=30)
        self.wait_until(lambda: competitor.getblockcount() == E - 2, timeout=30)
        self.wait_until(lambda: holder.getblockcount() == E - 2, timeout=30)
        assert_equal(self.bls_locks(holder), "handover")
        holder.reconsiderblock(last)
        self.wait_until(lambda: holder.getbestblockhash() == last and self.bls_locks(holder) == "retired", timeout=20)
        # (the competing chain has more work, and is refused for the lock now)
        assert_equal(status(holder, competing[1]), 'invalid')

        self.log.info("  a reorganisation back over E - 1 puts BLS locks in force again, and the P-384 lock binds on either side")
        holder.invalidateblock(last)
        self.wait_until(lambda: self.bls_locks(holder) == "handover")
        assert_equal(holder.getblockcount(), E - 2)
        assert_equal(self.scheme(holder, other), 'p384tvrf')
        assert_equal(status(holder, competing[1]), 'invalid')
        holder.reconsiderblock(last)
        self.wait_until(lambda: holder.getbestblockhash() == last and self.bls_locks(holder) == "retired", timeout=20)
        self.rejoin(1, 2, 3)
        self.sync_blocks()

        self.log.info("Every node is on one chain, and the payment is mined in the first block of the exclusive stage")
        assert_equal({n.getbestblockhash() for n in self.nodes}, {last})
        self.bump_mocktime(1)
        self.generate(node, 1)
        assert_equal(node.getblockcount(), E)
        for n in self.nodes:
            assert_equal(n.getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage'], 'exclusive')
            for txid in (paid, other, between, waiting[0]):
                assert_equal(n.getrawtransaction(txid, True)['confirmations'], 1)
        assert_equal(node.gettransaction(paid).get('walletconflicts'), [])

        self.log.info("From here a transaction gets the lock of the P-384 quorum, and a ChainLock of the P-384 quorum follows")
        after = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(after)
        assert_equal({self.scheme(n, after) for n in self.nodes}, {'p384tvrf'})
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", 0, self.nodes)
        self.bump_mocktime(1)
        tip = self.generate(node, 1)[0]
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
        assert_equal(node.getbestchainlock()['deciding'], 'p384tvrf')
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert_equal(n.getrawtransaction(paid, True)['chainlock'], True)


if __name__ == '__main__':
    LLMQP384HandoverTest().main()
