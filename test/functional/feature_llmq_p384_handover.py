#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""InstantSend locks across the start of the exclusive stage of the p384tvrf deployment.

The BLS quorums lock until block E - 1 and the P-384 quorums from the cut: the first moment, a
minute or more after a node saw block E - 1, at which it holds a ChainLock for a block at E or
above, or has eight blocks on E - 1. E is named a switch period ahead by the block
N = E - period - 1. Three properties must hold:

  P1  whether a block is valid does not depend on a lock that one node holds and another, a few
      blocks ahead or behind, never will;
  P2  whoever was shown a lock and acted on it does not lose the payment to an attack cheaper
      than today's, at a height the attacker knows in advance (a miner that withholds blocks
      included);
  P3  nothing a BLS quorum signs after the cut binds anybody.

The rules: a BLS lock is taken until the cut and never after; a lock that was taken binds every
block and the mempool until its transaction has the lock of the P-384 quorum or is under a
ChainLock, as on a node without this deployment; a transaction that holds a lock is reported as
locked; from N the P-384 quorums sign what the BLS quorums locked, and that lock carries the BLS
quorum's signature (version 3), so that before the cut it says nothing the BLS quorum did not
say; the lock of the P-384 quorum alone (version 2) is installed from the cut.

The scenarios, with real quorums and nodes at different tips, ChainLocks off from N - 1 (the
competing chains below race a ChainLock on a live network; feature_llmq_p384_handover_cl.py has
them on):

- transactions locked before N and still in the mempool at N (--backlog of them), one with a
  txid ground to sort last;
- a lock taken by one node at N - 1 and by another at N; a lock taken at N by a node that then
  reorganises to another block N;
- a node that only ever holds the BLS locks, and a miner that builds chains from E - 2 that
  spend what they lock: refused at E - 1, at E and after, by that node as by the network;
- the miner of block E spending the coins of a payment made before N;
- a transaction sent between E - 1 and the cut, and one sent after;
- a BLS lock that a node first sees after the cut.

Every one of them ends with every node on one chain and the payment intact.
"""

import time

from test_framework.messages import hash256, msg_generic, ser_compact_size
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, force_finish_mnsync, softfork_active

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
# llmq::BLS_LOCKS_CUT_DELAY, in seconds
BLS_LOCKS_CUT_DELAY = 60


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
        # (for its tip the node reports where it is, and it gets there when it has been told of
        # the block, which is after the block is connected)
        node.syncwithvalidationinterfacequeue()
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

    @staticmethod
    def asked(peer, inv_hash):
        getdata = peer.last_message.get("getdata")
        return getdata is not None and inv_hash in [inv.hash for inv in getdata.inv]

    def wait_asked(self, peer, inv_hash, timeout=60):
        """The node asks this peer for the object (requests are scheduled by the node's clock)."""
        self.wait_until(lambda: self.bump_mocktime(1) or self.asked(peer, inv_hash), timeout=timeout, sleep=0.5)

    def wait_asked_after_the_next(self, peers, inv_hash):
        """Two peers announced an object that a third has just delivered and the node did not keep.
        One of the two is asked at once and does not answer. The other is asked when that request
        has run out, if the node still wants the object then."""
        self.wait_until(lambda: any(self.asked(peer, inv_hash) for peer in peers), timeout=30)
        time.sleep(1)
        waiting = [peer for peer in peers if not self.asked(peer, inv_hash)]
        assert_equal(len(waiting), 1)
        self.wait_asked(waiting[0], inv_hash)

    def lock_bytes(self, node, txid):
        return bytes.fromhex(node.getislocks([txid])[0]['hex'])

    def bls_lock_of(self, lock):
        """The lock of the BLS quorum that a version 3 lock carries: its fields, and the BLS
        quorum's cycle and signature in place of the P-384 quorum's cycle and certificate."""
        assert_equal(lock[0], 3)
        cycle_at = 1 + len(ser_compact_size(lock[1])) + 36 * lock[1] + 32  # (fewer than 253 inputs)
        return bytes([1]) + lock[1:cycle_at] + lock[-128:]

    def status(self, n, block_hash):
        return next((tip['status'] for tip in n.getchaintips() if tip['hash'] == block_hash), None)

    def grind(self, coin):
        """A transaction that spends the coin and whose txid sorts after nearly every other."""
        node = self.nodes[0]
        address = node.getnewaddress()
        for i in range(20000):
            raw = node.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {address: round(0.999 - i * 1e-8, 8)})
            signed = node.signrawtransactionwithwallet(raw)['hex']
            internal = hash256(bytes.fromhex(signed))
            if internal[0] == 0xff:
                return signed, internal[::-1].hex()
        raise AssertionError("no txid found")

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

    # ---- the test ----

    def run_test(self):
        node = self.nodes[0]
        only_bls, raced, miner = self.nodes[1], self.nodes[2], self.nodes[3]
        masternodes = [mn.get_node(self) for mn in self.mninfo]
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
        while len(coins) < backlog + 6:
            outputs = {node.getnewaddress(): 1 for _ in range(min(500, backlog + 6 - len(coins)))}
            funding = node.sendmany("", outputs)
            vouts = node.getrawtransaction(funding, True)['vout']
            coins += [(funding, out['n']) for out in vouts if out['value'] == 1][:len(outputs)]
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 2)
        # (kept from the wallet's own choice of coins)
        node.lockunspent(False, [{'txid': txid, 'vout': vout} for txid, vout in coins])
        assert node.getblockcount() < NAMING - 2, node.getblockcount()
        self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())

        self.log.info("A miner is cut off two blocks below the naming block; ChainLocks go off one below")
        self.to_height(NAMING - 2, self.nodes)
        self.isolate(3)
        connected = [n for n in self.nodes if n is not miner]
        self.to_height(NAMING - 1, connected)
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", SPORK_OFF, connected)
        blocks = {NAMING - 1: node.getblock(node.getblockhash(NAMING - 1), 0)}
        assert_equal([self.bls_locks(n) for n in connected], ["binding"] * len(connected))

        def spend(coin):
            raw = node.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {node.getnewaddress(): 0.999})
            return node.sendrawtransaction(node.signrawtransactionwithwallet(raw)['hex'])

        self.log.info(f"{backlog} transactions get a BLS lock before the block that names the start of the exclusive stage")
        # (a few at a time: a member keeps a limited number of signing sessions per peer, and what
        # goes beyond is dropped, for the BLS quorum as for any)
        waiting = []
        for at in range(6, len(coins), 20):
            chunk = [spend(coin) for coin in coins[at:at + 20]]
            self.wait_for_instantlock(*chunk, nodes=connected, timeout=180)
            waiting += chunk

        self.log.info("A payment made before the naming block (its txid sorts last), shown as locked")
        ground_hex, ground = self.grind(coins[0])
        node.sendrawtransaction(ground_hex)
        self.wait_for_instantlock(ground, nodes=connected)
        assert node.gettransaction(ground)['instantlock']

        self.log.info("Another one, locked while one node is cut off: that node gets the lock after it has connected the naming block")
        self.isolate(1)
        connected = [n for n in connected if n is not only_bls]
        before_naming = spend(coins[1])
        self.wait_for_instantlock(before_naming, nodes=connected)
        before_naming_bls = self.lock_bytes(node, before_naming)
        assert_equal(before_naming_bls[0], 1)

        self.log.info("The naming block: BLS locks are taken and bind as ever, and the P-384 quorums sign what holds one")
        # InstantSend is off on the network when the block comes, and back on some seconds later:
        # what a node does at the start of the handover it does when InstantSend is on again
        self.set_spork("SPORK_2_INSTANTSEND_ENABLED", SPORK_OFF, connected)
        naming_time = time.time()
        self.empty_block(connected)
        assert_equal(node.getblockcount(), NAMING)
        blocks[NAMING] = node.getblock(node.getbestblockhash(), 0)
        # (a node that is told of no block looks where it stands every second)
        time.sleep(3)
        assert_equal([self.bls_locks(n) for n in connected], ["handover"] * len(connected))
        self.set_spork("SPORK_2_INSTANTSEND_ENABLED", 0, connected)
        stages = node.getdeploymentinfo()['deployments']['p384tvrf']['stages']
        assert_equal((stages['exclusive_height'], stages['exclusive_height_final']), (E, False))
        assert_equal(only_bls.getblockcount(), NAMING - 1)
        assert_equal(only_bls.submitblock(blocks[NAMING]), None)
        assert_equal(self.bls_locks(only_bls), "handover")
        self.offer(only_bls, before_naming, before_naming_bls).peer_disconnect()
        self.wait_until(lambda: self.scheme(only_bls, before_naming) == 'bls', timeout=30)
        assert self.reported_locked(only_bls, before_naming)

        self.log.info("A payment made at tip N is locked by the BLS quorum and shown as locked at once, whatever waits to be signed for")
        sent = time.time()
        at_naming = spend(coins[2])
        self.wait_until(lambda: self.bump_mocktime(1) or all(self.scheme(n, at_naming) is not None for n in connected), timeout=60)
        self.log.info(f"  locked on every node after {time.time() - sent:.1f} s")
        assert time.time() - sent < 30
        for n in connected:
            assert self.reported_locked(n, at_naming)

        self.log.info("Every transaction that holds a BLS lock gets the lock of the P-384 quorum, with the BLS quorum's signature in it")
        took = self.wait_for_p384_locks(waiting + [ground, before_naming, at_naming], connected, timeout=120 + 6 * backlog)
        self.log.info(f"  all {backlog + 3} hold it on every node {time.time() - naming_time:.0f} s after the naming block ({took:.0f} s of waiting)")
        both = self.lock_bytes(node, at_naming)
        assert_equal((both[0], self.lock_bytes(node, ground)[0], self.lock_bytes(node, waiting[0])[0]), (3, 3, 3))
        at_naming_bls = self.bls_lock_of(both)
        # No member was sent more sessions of the P-384 quorum than it keeps for one peer
        for mn_node in masternodes:
            with open(mn_node.debug_log_path, encoding='utf8') as log:
                dropped = [line for line in log if "too many sessions" in line and f"llmqType={LLMQ_P384_INSTANTSEND}" in line]
            assert_equal(dropped, [])
        self.offer(only_bls, at_naming, at_naming_bls).peer_disconnect()
        self.wait_until(lambda: self.scheme(only_bls, at_naming) == 'bls', timeout=30)

        self.log.info("A node reorganises from N to another block N (a one-block race at the naming block) and holds its locks")
        self.isolate(2)
        connected = [n for n in connected if n is not raced]
        assert_equal(miner.submitblock(blocks[NAMING - 1]), None)
        other_naming = [self.generateblock(miner, node.getnewaddress(), [], sync_fun=self.no_op)['hash'] for _ in range(2)]
        for block_hash in other_naming:
            raced.submitblock(miner.getblock(block_hash, 0))
        assert_equal((raced.getblockcount(), raced.getbestblockhash()), (NAMING + 1, other_naming[1]))
        assert_equal((self.scheme(raced, at_naming), self.scheme(raced, ground)), ('p384tvrf', 'p384tvrf'))

        self.log.info("The network goes on to E - 2, and every node follows")
        self.to_height(E - 2, connected)
        for height in range(NAMING + 1, E - 1):
            blocks[height] = node.getblock(node.getblockhash(height), 0)
        for n in (only_bls, raced, miner):
            for height in range(NAMING, E - 1):
                n.submitblock(blocks[height])
        assert_equal({n.getbestblockhash() for n in self.nodes}, {node.getbestblockhash()})
        for n in self.nodes:
            if n is not miner:
                assert self.reported_locked(n, ground)
                assert_equal(n.testmempoolaccept([self.conflicting(ground)])[0]['allowed'], False)
        assert_equal((self.scheme(only_bls, ground), self.scheme(only_bls, before_naming), self.scheme(only_bls, at_naming)), ('bls', 'bls', 'bls'))

        self.log.info("The miner builds two chains from E - 2 that spend what is locked; the network mines its E - 1")
        first_fork = [self.generateblock(miner, node.getnewaddress(), txs, sync_fun=self.no_op)['hash'] for txs in ([self.conflicting(before_naming)], [], [])]
        first_fork_hex = [miner.getblock(block_hash, 0) for block_hash in first_fork]
        miner.invalidateblock(first_fork[0])
        second_fork = [self.generateblock(miner, node.getnewaddress(), txs, sync_fun=self.no_op)['hash'] for txs in ([self.conflicting(at_naming)], [], [], [])]
        second_fork_hex = [miner.getblock(block_hash, 0) for block_hash in second_fork]
        miner.invalidateblock(second_fork[0])
        last = self.empty_block(connected)
        last_hex = blocks[E - 1] = node.getblock(last, 0)
        assert_equal(node.getblockcount(), E - 1)
        # (without a ChainLock the cut comes eight blocks on, and not within a minute)
        assert_equal([self.bls_locks(n) for n in connected], ["handover"] * len(connected))
        for n in (only_bls, raced):
            assert_equal(n.submitblock(last_hex), None)
        for fork, fork_hex in ((first_fork, first_fork_hex), (second_fork, second_fork_hex)):
            for n in (only_bls, raced, node, masternodes[0]):
                # (the first block is of the height of the tip, and is looked at when the chain on it is longer)
                with n.assert_debug_log(["conflicts with transaction lock"]):
                    for block_hex in fork_hex:
                        n.submitblock(block_hex)
                # with the lock of the BLS quorum alone as with both
                assert_equal((n.getbestblockhash(), {self.status(n, block_hash) for block_hash in fork} - {None}), (last, {'invalid'}))

        self.log.info("A BLS lock that a node first sees at tip E - 1 was held back: it binds, and is shown as a lock only with the P-384 quorum's")
        assert_equal(miner.submitblock(last_hex), None)
        assert_equal((miner.getblockcount(), self.bls_locks(miner), self.scheme(miner, before_naming)), (E - 1, "handover", None))
        self.offer(miner, before_naming, before_naming_bls).peer_disconnect()
        self.wait_until(lambda: self.scheme(miner, before_naming) == 'bls', timeout=30)
        assert not self.reported_locked(miner, before_naming)
        assert_equal(miner.testmempoolaccept([self.conflicting(before_naming)])[0]['allowed'], False)
        # (that is stored with the lock: the node does not show it after a restart either)
        self.restart_node(3)
        force_finish_mnsync(miner)
        assert_equal((self.scheme(miner, before_naming), self.reported_locked(miner, before_naming)), ('bls', False))
        assert_equal(miner.testmempoolaccept([self.conflicting(before_naming)])[0]['allowed'], False)
        self.offer(miner, before_naming, self.lock_bytes(node, before_naming)).peer_disconnect()
        self.wait_until(lambda: self.scheme(miner, before_naming) == 'p384tvrf', timeout=30)
        assert self.reported_locked(miner, before_naming)

        self.log.info("Block E: its miner cannot spend the coins of the payment made before the naming block")
        for n in (node, only_bls):
            assert_raises_rpc_error(None, "conflict-tx-lock", n.generateblock, node.getnewaddress(), [self.conflicting(ground)], invalid_call=False)
        self.bump_mocktime(1)
        first_exclusive = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(connected))[0]
        blocks[E] = node.getblock(first_exclusive, 0)
        assert_equal((node.getblockcount(), node.getdeploymentinfo()['deployments']['p384tvrf']['stages']['stage']), (E, 'exclusive'))
        for n in (only_bls, raced):
            assert_equal(n.submitblock(blocks[E]), None)
        paid = node.gettransaction(ground)
        assert_equal((paid['confirmations'], paid.get('walletconflicts'), paid['instantlock']), (1, [], True))

        self.log.info("Between E - 1 and the cut nothing new is locked: the BLS quorums have stopped, and a BLS lock can still arrive")
        between = node.sendtoaddress(node.getnewaddress(), 1)
        self.to_height(E - 1 + 7, connected)
        for _ in range(3):
            self.bump_mocktime(1)
            time.sleep(0.5)
        assert_equal([self.bls_locks(n) for n in connected], ["handover"] * len(connected))
        assert_equal({self.scheme(n, between) for n in connected}, {None})
        assert not self.reported_locked(node, between)

        self.log.info("  a node at a tip of the exclusive stage that is before its cut verifies the BLS quorum's signature from the last block that has BLS quorums")
        for height in range(E + 1, node.getblockcount() + 1):
            blocks[height] = node.getblock(node.getblockhash(height), 0)
        for height in range(E, node.getblockcount() + 1):
            assert_equal(miner.submitblock(blocks[height]), None)
        assert_equal((miner.getblockcount(), self.bls_locks(miner)), (E + 6, "handover"))
        # a lock with both signatures, and a BLS lock that comes late
        peer = self.offer(miner, at_naming, both)
        self.wait_until(lambda: self.scheme(miner, at_naming) == 'p384tvrf', timeout=30)
        assert_equal(self.lock_bytes(miner, at_naming), both)
        late_bls = self.bls_lock_of(self.lock_bytes(node, waiting[1]))
        peer.send_message(msg_generic(b"isdlock", late_bls))
        self.wait_until(lambda: self.scheme(miner, waiting[1]) == 'bls', timeout=30)
        assert not self.reported_locked(miner, waiting[1])
        peer.sync_with_ping()
        assert peer.is_connected
        peer.peer_disconnect()

        self.log.info("The cut: eight blocks on E - 1, and a minute after it. The P-384 quorums lock alone from here")
        self.empty_block(connected)
        for _ in range(3):
            self.bump_mocktime(1)
            time.sleep(0.5)
        # (eight blocks can come in less time than a lock takes)
        assert_equal([self.bls_locks(n) for n in connected], ["handover"] * len(connected))
        self.bump_mocktime(BLS_LOCKS_CUT_DELAY + 1)
        self.wait_until(lambda: [self.bls_locks(n) for n in connected] == ["retired"] * len(connected), timeout=20)
        self.wait_for_p384_locks([between], connected, timeout=120)
        assert_equal(self.lock_bytes(node, between)[0], 2)
        after = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_p384_locks([after], connected, timeout=60)
        assert self.reported_locked(node, after)

        self.log.info("  a node one block short of that has not cut: it keeps a lock of the P-384 quorum alone until it has")
        assert_equal((miner.getblockcount(), self.bls_locks(miner)), (E + 6, "handover"))
        one_short = spend(coins[3])
        self.wait_for_p384_locks([one_short], connected, timeout=60)
        with miner.assert_debug_log(["the lock of a P-384 quorum alone, before the cut: kept until then"]):
            self.offer(miner, one_short, self.lock_bytes(node, one_short)).peer_disconnect()
        assert_equal(self.scheme(miner, one_short), None)

        self.log.info("A BLS lock that a node first sees after its cut is not taken; the lock of the P-384 quorum is, and what is kept of it is the certificate")
        for height in range(E + 1, node.getblockcount() + 1):
            blocks[height] = node.getblock(node.getblockhash(height), 0)
        for n in (only_bls, raced, miner):
            for height in range(NAMING, node.getblockcount() + 1):
                if height in blocks:
                    n.submitblock(blocks[height])
            assert_equal(n.getbestblockhash(), node.getbestblockhash())
            self.wait_until(lambda: self.bls_locks(n) == "retired", timeout=20)
        unseen = waiting[2]
        unseen_both = self.lock_bytes(node, unseen)
        assert_equal(self.scheme(miner, unseen), None)
        self.offer(miner, unseen, self.bls_lock_of(unseen_both))
        for _ in range(4):
            self.bump_mocktime(1)
            time.sleep(0.5)
        assert_equal(self.scheme(miner, unseen), None)
        assert not self.reported_locked(miner, unseen)
        self.offer(miner, unseen, unseen_both)
        self.wait_until(lambda: self.scheme(miner, unseen) == 'p384tvrf', timeout=30)
        assert_equal(self.lock_bytes(miner, unseen), bytes([2]) + unseen_both[1:-128])
        # (and it has the lock it kept for its cut)
        self.wait_until(lambda: self.scheme(miner, one_short) == 'p384tvrf', timeout=30)

        self.log.info("A node that has cut stays past its cut when its tip goes back below where it cut, while block E - 1 is in its chain")
        cut_at = raced.getbestblockhash()
        assert_equal(raced.getblockcount(), E + 7)
        raced.invalidateblock(cut_at)
        assert_equal(raced.getblockcount(), E + 6)
        time.sleep(2)
        assert_equal(self.bls_locks(raced), "retired")
        self.offer(raced, one_short, self.lock_bytes(node, one_short)).peer_disconnect()
        self.wait_until(lambda: self.scheme(raced, one_short) == 'p384tvrf', timeout=30)
        self.log.info("  with another block E - 1 it has not cut; back on the one it cut at, it has")
        last_bls = raced.getblockhash(E - 1)
        raced.invalidateblock(last_bls)
        assert_equal(raced.getblockcount(), E - 2)
        self.wait_until(lambda: self.bls_locks(raced) == "handover", timeout=20)
        other_last_bls = self.generateblock(raced, raced.getnewaddress(), [], sync_fun=self.no_op)['hash']
        assert other_last_bls != last_bls
        assert_equal(raced.getblockcount(), E - 1)
        time.sleep(2)
        assert_equal(self.bls_locks(raced), "handover")
        raced.invalidateblock(other_last_bls)
        raced.reconsiderblock(last_bls)
        self.wait_until(lambda: raced.getbestblockhash() == node.getbestblockhash(), timeout=30)
        # (the clock stands still: this is the stored cut, not a minute waited again)
        self.wait_until(lambda: self.bls_locks(raced) == "retired", timeout=20)

        self.log.info("Every node is on one chain; ChainLocks come back, and the first one of the exclusive stage is the P-384 quorum's")
        self.rejoin(1, 2, 3)
        self.sync_blocks()
        self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", 0, self.nodes)
        self.bump_mocktime(1)
        tip = self.generate(node, 1)[0]
        self.wait_for_chainlocked_block_all_nodes(tip, timeout=60)
        assert_equal(node.getbestchainlock()['deciding'], 'p384tvrf')
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            for txid in (ground, before_naming, at_naming, between, after, waiting[0]):
                assert_equal(n.getrawtransaction(txid, True)['chainlock'], True)


if __name__ == '__main__':
    LLMQP384HandoverTest().main()
