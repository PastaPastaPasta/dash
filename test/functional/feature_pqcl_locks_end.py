#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLock certificates (deployment "pqcl"): BLS locks that contradict each other below the
enforcement height.

Whoever can sign for a BLS quorum can sign two things that contradict each other and give each
to half of the nodes just below the enforcement height: two InstantSend locks for transactions
that spend one coin (--locks=instantsend), or two ChainLocks for two blocks of one height
(--locks=chainlock). Each half then refuses the other half's chain. Where BLS locks end, such a
refusal is not for good:

- a certificate overrides an InstantSend lock on every node, as a ChainLock does (--members=3:
  three of the four members of the attestation quorum are in one half, and certify its chain);
- with the members split evenly no certificate forms. When the header chain of most work is a
  fixed number of blocks above the enforcement height, no node reads a BLS lock for any block
  anymore: the halves are on the chain of most work as soon as there is one, and it is
  certified (--members=2).

--below=k            the tip at which the locks are handed out is k blocks below the height
--lead=first|second  which half's chain is the first to get that far above the height
--ahead              that half is a block ahead from early on, and not only at the end
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.messages import CInv, hash256, msg_inv, ser_string, uint256_from_str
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
ENFORCE_HEIGHT = ACTIVATION + 40
#: PQCLParams::blsLocksEndDepth on regtest
LOCKS_END_DEPTH = 8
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


class PQCLLocksEndTest(PQCLTestFramework):
    CYCLE = CYCLE

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--locks", dest="locks", default="instantsend", choices=("instantsend", "chainlock"))
        parser.add_argument("--below", dest="below", type=int, default=3)
        parser.add_argument("--members", dest="members", type=int, default=2, choices=(2, 3))
        parser.add_argument("--lead", dest="lead", default="first", choices=("first", "second"))
        parser.add_argument("--ahead", dest="ahead", action="store_true")

    def set_test_params(self):
        # node 0: controller and miner. 4 masternodes. nodes 5, 6 and 7: plain full nodes.
        self.set_dash_test_params(8, 4)
        # Two of the four members of a BLS quorum make its signature: each half of the nodes
        # has two, which is what somebody has who can sign for the quorum without them
        self.set_dash_llmq_test_params(4, 2)

    def setup_network(self):
        for args in self.extra_args:
            args.extend([f"-pqclactivationheight={ACTIVATION}",
                         f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_HEIGHT}",
                         "-debug=pqcl", "-debug=chainlocks", "-debug=instantsend"])
        super().setup_network()

    def set_spork(self, name, value):
        self.nodes[0].sporkupdate(name, value)
        self.wait_for_sporks_same()

    def mine_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.mine(min(20, height - self.nodes[0].getblockcount()))

    def txid(self, raw):
        return hash256(bytes.fromhex(raw))[::-1].hex()

    def tips(self, nodes=None):
        return {node.getbestblockhash() for node in nodes or self.nodes}

    def certified_from_the_height(self, node):
        try:
            return node.pqcl("getcert")["height"] >= ENFORCE_HEIGHT
        except JSONRPCException:
            return False

    def status_of(self, node, block_hash):
        """What the node makes of the branch that ends with the block, if it knows of it"""
        return next((tip["status"] for tip in node.getchaintips() if tip["hash"] == block_hash), None)

    def mine_on(self, half):
        """One block on the chain of a half, which all of that half then have"""
        self.bump_mocktime(1)
        block = self.generate(self.miners[half], 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: self.tips(self.halves[half]) == {block}, timeout=60)
        return block

    def mine_each(self):
        return [self.mine_on(0), self.mine_on(1)]

    def ruled_out(self, half, block):
        """The nodes of a half have the block, on a branch that they have ruled out: not for good"""
        for node in self.halves[half]:
            self.wait_until(lambda: self.status_of(node, block) == "conflicting", timeout=60)

    def connect_all(self, hub):
        for node in self.nodes:
            node.setnetworkactive(True)
            node.setmocktime(self.mocktime)
        # Every node is a peer of both miners as well: a node hears of a chain that it has
        # ruled out from a node that is on it, and from no other
        for i in range(len(self.nodes)):
            for other in (hub, self.miners[0].index, self.miners[1].index):
                # The masternodes look for each other by themselves, and a connection that one
                # of them makes while the test makes the same one ends both
                for _ in range(5):
                    try:
                        if i != other:
                            self.ensure_connected(i, other)
                        break
                    except AssertionError:
                        continue

    def cut_off(self):
        """Every node off the network, and no connection left"""
        for node in self.nodes:
            node.setnetworkactive(False)
        for node in self.nodes:
            self.wait_until(lambda: node.getconnectioncount() == 0, timeout=30)

    def certified_tip(self, half):
        """Blocks on the chain of a half until one has its certificate on every node"""
        for _ in range(2 * CYCLE):
            self.bump_mocktime(1)
            tip = self.generate(self.miners[half], 1, sync_fun=self.no_op)[0]
            # The other half may take the chain for its certificate alone
            self.wait_until(lambda: self.tips(self.halves[half]) == {tip}, timeout=120)
            try:
                self.wait_for_cert(tip, timeout=10)
                return tip
            except AssertionError:
                continue
        raise AssertionError("no certificate formed")

    def hand_out_instantsend_locks(self):
        """Two transactions that share one coin and no more have different lock requests, and
        the quorum's members sign each when they are asked to. Each half gets one transaction,
        its lock, the other lock and the other transaction, with the other half off the
        network. Returns the transactions' ids."""
        node0 = self.nodes[0]
        coins = [coin for coin in node0.listunspent() if coin["amount"] >= 1 and coin["confirmations"] > 6][:3]
        assert_equal(len(coins), 3)

        def spend(first, second):
            inputs = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in (first, second)]
            amount = first["amount"] + second["amount"] - Decimal("0.001")
            raw = node0.createrawtransaction(inputs, {node0.getnewaddress(): amount})
            return node0.signrawtransactionwithwallet(raw)["hex"]
        raws = spend(coins[0], coins[1]), spend(coins[0], coins[2])
        self.locks = [self.create_isdlock(raw) for raw in raws]
        txids = [self.txid(raw) for raw in raws]
        self.cut_off()
        for half, own in zip(self.halves, (0, 1)):
            for node in half:
                node.setnetworkactive(True)
            senders = {}
            # First every node of the half has its transaction and the lock of it: a lock that
            # one node is given goes on to the others of its half by itself, and a node that
            # had the two locks before either transaction would keep the transaction that came
            # with the second one
            for node in half:
                senders[node.index] = node.add_p2p_connection(LockSender())
                try:
                    node.sendrawtransaction(raws[own])
                except JSONRPCException as e:
                    # A masternode has it from another masternode of its half
                    assert "txn-already-in-mempool" in e.error["message"], e.error
                senders[node.index].send_isdlock(self.locks[own])
            for node in half:
                def locked():
                    self.bump_mocktime(1, nodes=[node])
                    return node.getislocks([txids[own]])[0] != "None"
                self.wait_until(locked, timeout=60)
            # Then the other lock, and the transaction of that: it is not taken, for the lock
            # that the node holds
            for node in half:
                sender = senders[node.index]
                sender.send_isdlock(self.locks[1 - own])
                sender.sync_with_ping()
                node.syncwithvalidationinterfacequeue()
                self.bump_mocktime(1, nodes=[node])
                assert_raises_rpc_error(-26, "tx-txlock-conflict", node.sendrawtransaction, raws[1 - own])
                assert_equal(self.mempool(node), [txids[own]])
                node.disconnect_p2ps()
            for node in half:
                node.setnetworkactive(False)
            for node in half:
                self.wait_until(lambda: node.getconnectioncount() == 0, timeout=30)
        return txids

    def hand_out_chainlocks(self, members):
        """Each half mines a block, two members of the BLS quorum sign a ChainLock for it while
        the other two hear nothing, and each node of the half is given the block and the
        signature. Returns the two blocks."""
        self.cut_off()
        self.bump_mocktime(1)
        blocks = [self.generate(miner, 1, sync_fun=self.no_op)[0] for miner in self.miners]
        assert blocks[0] != blocks[1]
        height = self.miners[0].getblockcount()
        request_id = hash256(ser_string(b"clsig") + height.to_bytes(4, "little"))[::-1].hex()
        for pair, block, half, miner in zip((members[:2], members[2:]), blocks, self.halves, self.miners):
            for node in pair:
                node.setnetworkactive(True)
            self.connect_running(pair[0].index, pair[1].index)
            quorum = pair[0].quorum("selectquorum", 100, request_id)["quorumHash"]
            for node in pair:
                node.quorum("sign", 100, request_id, block, quorum)

            def recovered():
                self.bump_mocktime(1, nodes=pair)
                return any(node.quorum("hasrecsig", 100, request_id, block) for node in pair)
            self.wait_until(recovered, timeout=60)
            signer = next(node for node in pair if node.quorum("hasrecsig", 100, request_id, block))
            signature = signer.quorum("getrecsig", 100, request_id, block)["sig"]
            for node in pair:
                node.setnetworkactive(False)
            for node in pair:
                self.wait_until(lambda: node.getconnectioncount() == 0, timeout=30)
            raw = miner.getblock(block, 0)
            for node in half:
                if node is not miner:
                    assert_equal(node.submitblock(raw), None)
                assert_equal(node.submitchainlock(block, signature, height), height)
        return blocks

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
        instantsend = self.options.locks == "instantsend"

        self.log.info("A BLS quorum, a quorum of attestation keys, and the chain to just below the enforcement height")
        self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", 0)
        if instantsend:
            self.set_spork("SPORK_2_INSTANTSEND_ENABLED", 0)
            self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", OFF)
            self.mine_cycle_quorum()
        else:
            # ChainLocks are on, and nobody signs one unless asked to
            self.set_spork("SPORK_2_INSTANTSEND_ENABLED", OFF)
            self.set_spork("SPORK_19_CHAINLOCKS_ENABLED", 1)
            self.mine_quorum()
        self.set_spork("SPORK_17_QUORUM_DKG_ENABLED", OFF)
        self.mine_to(ACTIVATION)
        for mn in self.mninfo:
            self.register_key(mn)
        self.mine_transactions()
        self.mine(2 * CYCLE)
        assert node0.pqcl("quorum")["valid"]
        # The block after the tip is below the height: an InstantSend lock is read for it, and
        # a BLS signature can be its ChainLock
        assert_greater_than(self.options.below, 1)
        self.mine_to(ENFORCE_HEIGHT - self.options.below)
        members = [mn.get_node(self) for mn in self.mninfo]
        in_first = self.options.members
        self.halves = ([node0, early] + members[:in_first], [late, last] + members[in_first:])
        self.miners = (node0, late)

        if instantsend:
            self.log.info("Two InstantSend locks that contradict each other, in one order to one half of the nodes and in the other to the rest")
            txids = self.hand_out_instantsend_locks()
            self.connect_all(hub)
            self.log.info("Each half mines its transaction, and rules out the other half's block for the lock it holds: not for good")
            # A node looks at a block when it is more than the node has. The first half's block
            # is that to the second half; then the second half's second block to the first
            forks = [self.mine_on(0)]
            self.ruled_out(1, forks[0])
            forks.append(self.mine_on(1))
            self.ruled_out(0, self.mine_on(1))
            self.mine_on(0)
            for miner, block, txid in zip(self.miners, forks, txids):
                assert txid in miner.getblock(block)["tx"]
        else:
            self.log.info("Two ChainLocks for two blocks of one height, one to each half of the nodes")
            assert_equal(self.options.members, 2)
            forks = self.hand_out_chainlocks(members)
            self.connect_all(hub)
            # Each half hears of the other half's chain with its next block, takes the headers
            # and connects nothing of it
            tips = self.mine_each()
            self.ruled_out(1, tips[0])
            self.ruled_out(0, tips[1])
            for half, block in zip(self.halves, forks):
                for node in half:
                    best = node.getbestchainlock()
                    assert_equal(best["blockhash"], block)
                    assert best["signature"] != ZERO_SIG
        fork_height = node0.getblock(forks[0])["height"]
        assert_greater_than(ENFORCE_HEIGHT, fork_height)

        if self.options.members == 3:
            self.log.info("Three of the four members are on one chain: its certificate overrides the lock on every node")
            winner, loser = 0, 1
            while node0.getblockcount() < ENFORCE_HEIGHT - 1:
                self.mine_each()
            tip = self.certified_tip(winner)
        else:
            self.log.info("With two members on each chain there is no certificate, and a lock holds for as long as BLS locks do")
            winner = 0 if self.options.lead == "first" else 1
            loser = 1 - winner
            if self.options.ahead:
                # One block more on one chain from here on. A lock is a lock: the others do not
                # come over for the work
                self.mine_on(winner)
            end = ENFORCE_HEIGHT + LOCKS_END_DEPTH
            while self.miners[loser].getblockcount() < end - 2:
                self.mine_each()
            while self.miners[winner].getblockcount() < end - 1:
                self.mine_on(winner)
            # Past the height by all but the last block, and one chain is of more work than the
            # other: two chains all the same, and nothing certified
            assert_greater_than(self.miners[loser].getblockcount(), ENFORCE_HEIGHT)
            assert_equal(len(self.tips()), 2)
            for node in self.nodes:
                assert not self.certified_from_the_height(node)
                assert not node.pqcl("status")["blsLocksOver"]

            self.log.info("When the headers are far enough above the height, no node reads a BLS lock for any block")
            # The other half hears of it by the headers of a chain that it has ruled out
            tip = self.mine_on(winner)
            assert_equal(self.miners[winner].getblockcount(), end)
            self.wait_until(lambda: self.tips() == {tip}, timeout=120)
            for node in self.nodes:
                assert node.pqcl("status")["blsLocksOver"]
            # Every member is on the one chain, and the next blocks are certified
            tip = self.certified_tip(winner)

        self.wait_until(lambda: self.tips() == {tip}, timeout=120)
        self.wait_for_chainlocked_block_all_nodes(tip)
        for node in self.nodes:
            best = node.getbestchainlock()
            assert_equal((best["blockhash"], best["signature"]), (tip, ZERO_SIG))
            assert_equal(node.getblockhash(fork_height), forks[winner])
            if instantsend:
                assert_greater_than(node.getrawtransaction(txids[winner], True)["confirmations"], 0)
                # The transaction that lost is in no mempool, as its block is in no chain
                assert txids[loser] not in node.getrawmempool()

        self.log.info("A node that restarts stays on the chain, and a node that syncs it from the first block ends on it")
        for node in (self.halves[loser][1], self.halves[winner][1]):
            self.restart_node(node.index)
            node.setmocktime(self.mocktime)
            force_finish_mnsync(node)
            assert_equal(node.getbestblockhash(), tip)
            # What the node knew of BLS locks is what its chain says, after a restart too
            assert_equal(node.pqcl("status")["blsLocksOver"], node.getblockcount() >= ENFORCE_HEIGHT + LOCKS_END_DEPTH)
            self.connect_nodes(node.index, hub)
        initialize_datadir(self.options.tmpdir, len(self.nodes), self.chain)
        self.add_nodes(1, extra_args=[self.extra_args[early.index]])
        new = self.nodes[-1]
        self.start_node(new.index)
        force_finish_mnsync(new)
        new.setmocktime(self.mocktime)
        self.connect_nodes(new.index, hub)
        self.sync_blocks()
        if instantsend:
            sender = new.add_p2p_connection(LockSender())
            for lock in reversed(self.locks):
                sender.send_isdlock(lock)
                sender.sync_with_ping()
        tip = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(tip)
        assert_equal(self.tips(), {tip})


if __name__ == '__main__':
    PQCLLocksEndTest().main()
