#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Post-quantum outputs are switched on, by an option, on a network that has the other features active.

The network is the one of feature_pq_combined_evo.py, with what a devnet has by default: Evo
masternodes only, InstantSend on the quorums of BLS24-509 after the switch, certificates with a cycle
of 24 blocks. Lattice keys, quorums on BLS24-509 and ML-DSA-65 certificates are active and the
certificates are enforced. Then -pqvbparams=pq:... is given to the nodes, with an activation height
that lies ahead:

- a node with the option and a node without it: transactions reach the node without the option and
  not the one with it, and a node with the option that is behind does not catch up from peers
  without it. With the option on the wallet and mining node first, and no block mined while a node
  is restarted, every node follows, and locks and certificates go on;
- a masternode goes back to running without the option before the height, and forward again;
- the miner signals, the deployment locks in, and the outputs are active at the height that was set;
- addresses of every type come from the wallet; outputs of every type are funded and spent through
  the witness; the spends are locked by the quorums on BLS24-509, are in the block template of a
  client that names the rule "pq" and in no other, are mined, and their block is under a certificate;
- a node that was not given the option follows up to the block before the first witness spend, and
  follows again once it is started with the option;
- a plain node, a masternode and the wallet node are restarted with a locked witness spend in their
  mempools, a node starts from nothing, and blocks across the activation height are disconnected and
  connected again;
- a wallet that holds post-quantum coins only pays.

--dump=<file> writes what the RPCs return for these outputs, spends and blocks, as JSON."""

import json
from decimal import Decimal

import feature_pq_combined
from feature_pq_combined import LLMQ_TEST_BLS24
from feature_pq_combined_evo import PqCombinedEvoTest
from test_framework.util import assert_equal, assert_greater_than, force_finish_mnsync, initialize_datadir

PQCL_CYCLE = 24
LLMQ_TEST_DIP0024_BLS24 = 112
LOCK_VERSION_BLS24 = "02"
WINDOW = 10
THRESHOLD = 8
TYPES = ("shrincs", "slhdsa", "hybrid", "fallback", "mldsa")


def short(obj):
    """The same object with long strings cut"""
    if isinstance(obj, dict):
        return {k: short(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [short(v) for v in obj[:6]] + ([f"... {len(obj) - 6} more"] if len(obj) > 6 else [])
    if isinstance(obj, str) and len(obj) > 80:
        return f"{obj[:24]}... ({len(obj)} chars)"
    if isinstance(obj, Decimal):
        return str(obj)
    return obj


class PqCombinedOutputsTest(PqCombinedEvoTest):
    CYCLE = PQCL_CYCLE

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--dump", dest="dump", default=None, help="Write what the RPCs return to this file, as JSON")

    def set_test_params(self):
        super().set_test_params()
        self.bls24_quorums = 0
        self.dumped = {}

    def setup_network(self):
        # (the sequence of feature_pq_combined.py mines by this number)
        feature_pq_combined.CYCLE = PQCL_CYCLE
        super().setup_network()

    # The heights of the certificates leave room for the cycle of quorums that takes InstantSend to BLS24-509

    @property
    def pqcl_height(self):
        return self._pqcl_height + 4 * PQCL_CYCLE

    @pqcl_height.setter
    def pqcl_height(self, height):
        self._pqcl_height = height

    @property
    def enforce_height(self):
        return self._enforce_height + 8 * PQCL_CYCLE

    @enforce_height.setter
    def enforce_height(self, height):
        self._enforce_height = height

    def schedule(self):
        args = [arg for arg in super().schedule() if arg != "-llmqinstantsenddip0024bls24=none" and not arg.startswith("-pqclparams=")]
        return args + [f"-pqclparams=mldsa65:4:3:{PQCL_CYCLE}:{self.enforce_height}:-1"]

    def mine_quorum(self, *args, **kwargs):
        result = super().mine_quorum(*args, **kwargs)
        if kwargs.get("llmq_type") == LLMQ_TEST_BLS24:
            self.bls24_quorums += 1
            if self.bls24_quorums == 2:
                # The switch waits for the quorums of every role: those of InstantSend are rotated
                self.mine_cycle_quorum(llmq_type_name="llmq_test_dip0024_bls24", llmq_type=LLMQ_TEST_DIP0024_BLS24)
        return result

    def dump(self, name, obj):
        if self.options.dump is None:
            return
        self.dumped[name] = short(obj)
        with open(self.options.dump, "w", encoding="utf-8") as f:
            json.dump(self.dumped, f, indent=1, default=str)

    def others(self, *left_out):
        return [n for n in self.nodes if n not in left_out]

    def live(self, what, nodes=None):
        """A payment is locked by the quorums on BLS24-509, mined, and under a ChainLock that is a certificate, on `nodes`"""
        nodes = nodes or self.nodes
        node = self.nodes[0]
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid, nodes=nodes)
        assert_equal(node.getislocks([txid])[0]["hex"][:2], LOCK_VERSION_BLS24)
        self.bump_mocktime(1, nodes=nodes)
        self.mine_transactions(nodes=nodes)
        tip = self.mine_until_attested(nodes=nodes)
        for n in nodes:
            self.wait_for_chainlocked_block(n, tip)
            best = n.getbestchainlock()
            assert_equal((best["blockhash"], best["proof_scheme"]), (tip, "mldsa65"))
            assert_equal(n.getbestblockhash(), node.getbestblockhash())
        self.log.info(f"{what}: an InstantSend lock and a ChainLock by certificate at height {node.getblockcount()} on {len(nodes)} nodes")

    def restart_with(self, index, more_args=(), args=None):
        """The node is stopped and started on its data directory with more options, or with `args`"""
        node = self.nodes[index]
        mn = next((mn for mn in self.mninfo if mn.nodeIdx == index), None)
        self.stop_node(index)
        if args is not None:
            self.extra_args[index] = list(args)
        self.extra_args[index].extend(more_args)
        if mn is not None:
            self.start_masternode(mn)
        else:
            self.start_node(index, extra_args=self.extra_args[index])
            force_finish_mnsync(node)
        if index == 0:
            for other in range(1, len(self.nodes)):
                self.connect_running(other, 0)
        else:
            self.connect_running(index, 0)
        if mn is not None:
            self.wait_until(lambda: node.masternode("status")["state"] == "READY")

    def add_late_node(self, args):
        index = len(self.nodes)
        initialize_datadir(self.options.tmpdir, index, self.chain, self.disable_autoconnect)
        self.add_nodes(1, extra_args=[list(args)])
        self.extra_args.append(list(args))
        late = self.nodes[index]
        self.start_node(index, extra_args=self.extra_args[index])
        force_finish_mnsync(late)
        self.connect_running(index, 0)
        return late

    def spend(self, node, txid, vout, amount, dest):
        raw = node.createrawtransaction([{"txid": txid, "vout": vout}], {dest: amount - Decimal("0.001")})
        signed = node.signrawtransactionwithwallet(raw)
        assert signed["complete"], signed
        return signed["hex"]

    def fund_output(self, node, address, amount):
        txid = node.sendtoaddress(address, amount)
        tx = node.gettransaction(txid, True, True)["decoded"]
        return txid, next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == address)

    def run_test(self):
        super().run_test()
        node = self.nodes[0]
        plain = self.plain_node()
        masternodes = [mn.get_node(self) for mn in self.mninfo]
        assert node.pqcl("status")["enforced"]
        deployments = node.getdeploymentinfo()["deployments"]
        assert all(deployments[name]["active"] for name in ("pqmn", "bls24", "pqcl"))
        assert not deployments.get("pq", {}).get("active", False)
        self.dump("getdeploymentinfo before the option", node.getdeploymentinfo())
        self.live("Lattice keys, BLS24-509 and enforced certificates, before the option")

        min_height = (node.getblockcount() // WINDOW + 20) * WINDOW
        option = f"-pqvbparams=pq:0:9999999999:{min_height}:{WINDOW}:{THRESHOLD}"
        self.log.info(f"{option} on one masternode: what passes between it and the nodes without the option")
        first = self.mninfo[0].nodeIdx
        first_node = self.nodes[first]
        without = self.others(first_node)
        self.restart_with(first, more_args=[option])
        assert_equal(first_node.getdeploymentinfo()["deployments"]["pq"]["bip9"]["min_activation_height"], min_height)
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        self.wait_for_instantlock(txid, nodes=without)
        # It asks for a transaction with its witnesses, and a node without the option does not answer that
        assert txid not in first_node.getrawmempool()
        # A block reaches it where a peer sends it as a compact block. One that it has to ask for, with
        # its witnesses, it does not get: after a restart it is behind and stays there.
        self.stop_node(first)
        self.bump_mocktime(3, nodes=without)
        self.generate(node, 3, sync_fun=lambda: self.sync_blocks(without))
        self.start_masternode(self.mninfo[0])
        self.connect_running(first, 0)
        self.wait_until(lambda: first_node.getblockchaininfo()["headers"] == node.getblockcount())
        self.generate(node, 1, sync_fun=lambda: self.sync_blocks(without))
        self.wait_until(lambda: first_node.getblockchaininfo()["headers"] == node.getblockcount())
        assert_equal(first_node.getblockcount(), node.getblockcount() - 4)
        self.log.info(f"The masternode with the option gets no transaction from the others, and four blocks behind after a "
                      f"restart it stays at {first_node.getblockcount()} of {node.getblockcount()}")

        self.log.info("The wallet and mining node gets the option, then every other masternode, and no block is mined while one restarts")
        self.restart_with(0, more_args=[option])
        self.restart_with(first)
        self.sync_blocks()
        self.live("Wallet node and one masternode with the option, four masternodes and the plain node without")
        self.one_chain()
        for mn in self.mninfo[1:]:
            self.restart_with(mn.nodeIdx, more_args=[option])
            self.sync_blocks()
            self.live(f"Masternode {mn.nodeIdx} has the option")
            self.one_chain()
        assert_greater_than(min_height, node.getblockcount())
        self.dump("getdeploymentinfo with the option, before the height", node.getdeploymentinfo())

        self.log.info("Before the height a masternode goes back to running without the option, and forward again")
        back = self.mninfo[-1].nodeIdx
        with_option = list(self.extra_args[back])
        self.restart_with(back, args=[arg for arg in with_option if arg != option])
        self.sync_blocks()
        assert not self.nodes[back].getdeploymentinfo()["deployments"].get("pq", {}).get("active", False)
        self.live(f"Masternode {back} without the option again")
        self.one_chain()
        self.restart_with(back, args=with_option)
        self.sync_blocks()
        self.live(f"Masternode {back} with the option again")
        self.one_chain()

        self.log.info("The miner signals; every node follows, the plain node without the option too")
        bip9 = node.getdeploymentinfo()["deployments"]["pq"]["bip9"]
        self.log.info(f"getdeploymentinfo, deployments.pq.bip9: {bip9}")
        assert bip9["status"] in ("started", "locked_in")
        while not node.getpqinfo()["active"]:
            self.mine(1)
            assert_greater_than(min_height + WINDOW, node.getblockcount())
        active_height = node.getblockcount() + 1
        assert_equal(active_height, min_height)
        self.log.info(f"The outputs are active from height {active_height}")
        self.one_chain()
        self.dump("getdeploymentinfo active", node.getdeploymentinfo())
        self.dump("getpqinfo active", node.getpqinfo())
        self.mine(2)
        self.live("After the activation height, before any post-quantum output")
        self.one_chain()

        self.log.info("Addresses of every type, from the wallet")
        addresses = {t: node.pqgetnewaddress("", t) for t in TYPES}
        for t, address in addresses.items():
            self.dump(f"validateaddress {t}", node.validateaddress(address))
            self.dump(f"getaddressinfo {t}", node.getaddressinfo(address))
            assert address.startswith("dsrt1z")
            assert_equal(masternodes[0].validateaddress(address)["isvalid"], True)
        assert_equal(plain.validateaddress(addresses["shrincs"])["isvalid"], False)
        self.dump("pqgetwalletinfo", node.pqgetwalletinfo())
        self.dump("decodescript", node.decodescript(node.validateaddress(addresses["shrincs"])["scriptPubKey"]))

        self.log.info("Outputs of every type are funded: the payments are locked and mined, and the node without the option takes their block")
        optioned = self.others(plain)
        utxos = {t: self.fund_output(node, a, 10) for t, a in addresses.items()}
        for txid, _ in utxos.values():
            self.wait_for_instantlock(txid, nodes=optioned)
        self.bump_mocktime(1)
        funding_block = self.mine(1)[0]
        assert all(txid in node.getblock(funding_block)["tx"] for txid, _ in utxos.values())
        assert_equal(plain.getbestblockhash(), funding_block)
        self.dump("gettxout of a post-quantum output", node.gettxout(*utxos["shrincs"]))
        assert_equal(node.gettxout(*utxos["shrincs"])["scriptPubKey"]["type"], "pqmerkleroot")
        assert_equal(plain.gettxout(*utxos["shrincs"])["scriptPubKey"]["type"], "nonstandard")

        self.log.info("Every type is spent through the witness: locked by the quorums on BLS24-509, in the template of a client that names the rule, mined, certified")
        dest = node.getnewaddress()
        spends = {}
        for t, (txid, vout) in utxos.items():
            tx_hex = self.spend(node, txid, vout, Decimal(10), dest)
            decoded = node.decoderawtransaction(tx_hex)
            if t == "shrincs":
                self.dump("decoderawtransaction of a witness spend", decoded)
            spends[t] = node.sendrawtransaction(tx_hex)
            self.log.info(f"  {t}: {decoded['size']} bytes, {decoded['vsize']} virtual bytes, weight {decoded['weight']}, "
                          f"witness items of {[len(i) // 2 for i in decoded['vin'][0]['txinwitness']]} bytes")
        for txid in spends.values():
            self.wait_for_instantlock(txid, nodes=optioned)
            assert_equal(node.getislocks([txid])[0]["hex"][:2], LOCK_VERSION_BLS24)
        self.dump("getmempoolentry of a witness spend", node.getmempoolentry(spends["shrincs"]))
        self.dump("getrawtransaction of a witness spend (mempool)", node.getrawtransaction(spends["shrincs"], True))

        def holds(template):
            return sum(txid in {entry["hash"] for entry in template["transactions"]} for txid in spends.values())
        plain_template = node.getblocktemplate()
        pq_template = node.getblocktemplate({"rules": ["pq"]})
        self.dump("getblocktemplate without rules", plain_template)
        self.dump("getblocktemplate with rules pq", pq_template)
        assert_equal((holds(plain_template), holds(pq_template)), (0, len(spends)))
        assert_equal((pq_template["sizelimit"], pq_template["weightlimit"], pq_template["witnesslimit"]), (2000000, 8000000, 4000000))
        self.bump_mocktime(1)
        witness_block = self.mine(1, nodes=optioned)[0]
        assert all(txid in node.getblock(witness_block)["tx"] for txid in spends.values())
        self.dump("getblock 1 of a block with witness spends", node.getblock(witness_block, 1))
        self.dump("getblock 2 of a block with witness spends", node.getblock(witness_block, 2))
        self.dump("getrawtransaction of a witness spend (mined)", node.getrawtransaction(spends["shrincs"], True, witness_block))
        self.dump("getblockstats of a block with witness spends", node.getblockstats(witness_block))
        tip = self.mine_until_attested(nodes=optioned)
        for n in optioned:
            self.wait_for_chainlocked_block(n, tip)
            assert_equal((n.getbestchainlock()["blockhash"], n.getbestchainlock()["proof_scheme"]), (tip, "mldsa65"))
            assert n.getblock(witness_block)["chainlock"]

        self.log.info("The node without the option stops below the first block with a witness spend, and follows again with the option")
        witness_height = node.getblock(witness_block)["height"]
        assert_equal(plain.getblockcount(), witness_height - 1)
        assert any((tip["hash"], tip["status"]) == (witness_block, "invalid") for tip in plain.getchaintips())
        self.restart_with(plain.index, more_args=[option])
        self.sync_blocks()
        self.live("Every node with the option")
        self.one_chain()

        self.log.info("A plain node, a masternode and the wallet node are restarted with a locked witness spend in their mempools")
        txid, vout = self.fund_output(node, addresses["slhdsa"], 3)
        self.wait_for_instantlock(txid)
        self.mine_transactions()
        waiting = node.sendrawtransaction(self.spend(node, txid, vout, Decimal(3), dest))
        self.wait_for_instantlock(waiting)
        for index in (plain.index, self.mninfo[0].nodeIdx, 0):
            self.restart_with(index)
            self.sync_blocks()
            n = self.nodes[index]
            self.wait_until(lambda: n.getmempoolinfo()["loaded"])
            assert waiting in n.getrawmempool()
            assert n.getrawtransaction(waiting, True)["instantlock"]
        self.bump_mocktime(1)
        assert waiting in node.getblock(self.mine_transactions())["tx"]
        self.live("After the restarts")
        self.one_chain()

        self.log.info("A node that starts from nothing with every option")
        late = self.add_late_node(self.extra_args[plain.index])
        self.sync_blocks([node, late], timeout=240)
        tip = self.mine_until_attested()
        self.wait_for_chainlocked_block(late, tip)
        assert_equal((late.getbestchainlock()["blockhash"], late.getpqinfo()["active"]), (tip, True))
        self.one_chain()

        self.log.info("The blocks from below the activation height on are disconnected and connected again, on the plain node and on the wallet node")
        target = node.getblockhash(active_height - 1)
        for n in (plain, node):
            tip = n.getbestblockhash()
            balance = n.getbalance() if n is node else None
            n.invalidateblock(target)
            # (the ChainLock above brings the node back by itself; asked again here in case it has not yet)
            n.reconsiderblock(target)
            self.wait_until(lambda: n.getbestblockhash() == tip, timeout=120)
            assert_equal(n.getpqinfo()["active"], True)
            if n is node:
                assert_equal(n.getbalance(), balance)
        self.bump_mocktime(10 * 60 + 1)
        self.mine(2)
        self.live("After the reorganisation")
        self.one_chain()

        self.log.info("A wallet that holds post-quantum coins only pays")
        plain.createwallet("pqonly")
        pq_wallet = plain.get_wallet_rpc("pqonly")
        receive = [pq_wallet.pqgetnewaddress("", "shrincs") for _ in range(2)] + [pq_wallet.pqgetnewaddress("", "mldsa")]
        for address in receive:
            self.wait_for_instantlock(node.sendtoaddress(address, 2))
        self.mine_transactions()
        assert_equal(pq_wallet.getbalance(), 6)
        self.dump("listunspent of a post-quantum wallet", pq_wallet.listunspent())
        paid = pq_wallet.sendtoaddress(node.getnewaddress(), 5)
        self.wait_for_instantlock(paid)
        assert_equal(len(pq_wallet.gettransaction(paid, True, True)["decoded"]["vin"]), 3)
        self.mine_transactions()
        self.live("At the end")
        self.one_chain()


if __name__ == '__main__':
    PqCombinedOutputsTest().main()
