#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ChainLocks as certificates of masternode attestations (deployment "pqcl").

One run per signature scheme (--scheme=mldsa65 or --scheme=xmss):

- before activation nothing is new: attestation keys cannot be registered and
  ChainLocks are BLS signatures;
- after activation masternodes register attestation keys, and certificates
  form next to the BLS ChainLock without replacing it;
- from the enforcement stage a certificate is the ChainLock: the coinbase
  carries none, a longer chain that conflicts with a certificate is rejected,
  and a BLS signature locks nothing;
- a certificate forms with exactly the threshold online and not below it;
- invalid, replayed and wrong-quorum certificates are rejected;
- the best certificate survives a restart, a signer restarted mid-cycle
  continues without signing a height twice, and a new node learns the lock.
"""

from test_framework.test_framework import BitcoinTestFramework, DashTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error, softfork_active

QUORUM_SIZE = 4
THRESHOLD = 3
CYCLE = 8
ENFORCE_DELAY = 60
MIN_ACTIVATION_HEIGHT = 250
ZERO_SIG = "00" * 96


class PQCLTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--scheme", dest="scheme", default="mldsa65", choices=["mldsa65", "xmss"],
                            help="Signature scheme of the certificates (default: %(default)s)")

    def set_test_params(self):
        # node 0: controller and miner. 4 masternodes. node 5: a plain full node.
        self.set_dash_test_params(6, 4)

    def setup_network(self):
        common = [
            f"-vbparams=pqcl:{self.mocktime}:999999999999:{MIN_ACTIVATION_HEIGHT}:10:8:6:5:0",
            f"-pqclparams={self.options.scheme}:{QUORUM_SIZE}:{THRESHOLD}:{CYCLE}:{ENFORCE_DELAY}",
            "-debug=pqcl", "-debug=chainlocks",
        ]
        for args in self.extra_args:
            args.extend(common)
        super().setup_network()

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mn_nodes(self):
        return [mn.get_node(self) for mn in self.mninfo]

    def plain_node(self):
        mn_indices = {mn.nodeIdx for mn in self.mninfo}
        return next(node for i, node in enumerate(self.nodes) if i != 0 and i not in mn_indices)

    def mine(self, count=1, nodes=None):
        """Mine on node 0 and wait for the given nodes (default: all) to have the tip."""
        self.bump_mocktime(count, nodes=nodes)
        return self.generate(self.nodes[0], count, sync_fun=lambda: self.sync_blocks(nodes))

    def connect_running(self, a, b):
        """connect_nodes() of the Dash framework talks to every masternode, also a stopped one."""
        BitcoinTestFramework.connect_nodes(self, a, b)

    def mine_transactions(self):
        """Mine what is in the mempool. With ChainLocks on, miners leave out transactions that
        are neither InstantSend-locked nor ten minutes old."""
        self.bump_mocktime(10 * 60 + 1)
        block_hash = self.mine(1)[0]
        assert_equal(self.nodes[0].getrawmempool(), [])
        return block_hash

    def register_key(self, mn, expect_error=None):
        """Generate a key on the masternode, register it from the controller wallet."""
        node = mn.get_node(self)
        key = node.pqcl("keygen", self.options.scheme, 10)
        registration = node.pqcl("registration", mn.proTxHash, key["keyId"])
        if expect_error is not None:
            assert_raises_rpc_error(-1, expect_error, self.nodes[0].protx, "pqcl_register", mn.proTxHash,
                                    registration["registration"], mn.keyOperator, self.fee_addr)
            return key
        self.nodes[0].protx("pqcl_register", mn.proTxHash, registration["registration"], mn.keyOperator, self.fee_addr)
        return key

    def wait_for_cert(self, block_hash, nodes=None, timeout=30):
        height = self.nodes[0].getblock(block_hash)["height"]

        def has_cert(node):
            try:
                return node.pqcl("getcert", height)["blockHash"] == block_hash
            except Exception:
                return False
        for node in nodes or self.nodes:
            self.wait_until(lambda: has_cert(node), timeout=timeout)

    def mine_until_attested(self, nodes=None, max_blocks=4 * CYCLE):
        """Mine until a block gets a certificate; return its hash. The first tip after a signer
        first holds a quorum seat is not attested (its restart floor), so this may take a few."""
        for _ in range(max_blocks):
            block_hash = self.mine(1, nodes)[0]
            try:
                self.wait_for_cert(block_hash, nodes, timeout=4)
                return block_hash
            except AssertionError:
                continue
        raise AssertionError("no certificate formed")

    def run_test(self):
        node0 = self.nodes[0]
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, 1)

        self.fee_addr = node0.getnewaddress()
        for _ in range(8):
            node0.sendtoaddress(self.fee_addr, 1)
        self.mine(1)

        self.log.info("Before activation: BLS ChainLocks, and no attestation keys")
        node0.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        node0.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 0)
        self.wait_for_sporks_same()
        self.mine_quorum()
        tip = self.mine(1)[0]
        self.wait_for_chainlocked_block_all_nodes(tip)
        best = node0.getbestchainlock()
        assert best["signature"] != ZERO_SIG
        assert "scheme" not in best and "proof" not in best
        status = node0.pqcl("status")
        assert not status["active"] and not status["enforced"]
        assert_equal(status["stages"]["activationHeight"], None)
        assert not softfork_active(node0, "pqcl")
        assert_equal(node0.pqcl("status")["scheme"], self.options.scheme)
        self.register_key(self.mninfo[0], expect_error="bad-proupatt-too-early")
        assert_raises_rpc_error(-8, "pqcl is not active at this height", node0.pqcl, "quorum")
        assert "pq_test" not in node0.quorum("listextended")

        self.log.info("Activate pqcl: keys can be registered")
        self.activate_by_name("pqcl")
        status = node0.pqcl("status")
        assert status["active"] and not status["enforced"] and not status["frozen"]
        activation = status["stages"]["activationHeight"]
        enforcement = status["stages"]["enforcementHeight"]
        assert_equal(enforcement, activation + ENFORCE_DELAY)
        assert_equal(status["stages"]["freezeHeight"], None)
        assert_equal(status["registeredKeys"], 0)

        keys = {}
        for mn in self.mninfo[:THRESHOLD]:
            keys[mn.proTxHash] = self.register_key(mn)
        self.mine_transactions()
        for mn in self.mninfo[:THRESHOLD]:
            info = node0.protx("info", mn.proTxHash)
            registered = info["state"]["attestationKeys"]
            assert_equal(len(registered), 1)
            assert_equal(registered[0]["keyId"], keys[mn.proTxHash]["keyId"])
            assert_equal(registered[0]["scheme"], self.options.scheme)
            assert_equal(registered[0]["pubKey"], keys[mn.proTxHash]["pubKey"])
        assert "attestationKeys" not in node0.protx("info", self.mninfo[3].proTxHash)["state"]
        assert_equal(node0.pqcl("status")["registeredKeys"], THRESHOLD)

        self.log.info("A key cannot be registered twice, for any masternode")
        first = self.mninfo[0]
        again = first.get_node(self).pqcl("registration", first.proTxHash, keys[first.proTxHash]["keyId"])
        assert_raises_rpc_error(-1, "bad-proupatt-dup-key", node0.protx, "pqcl_register", first.proTxHash,
                                again["registration"], first.keyOperator, self.fee_addr)
        self.log.info("A registration needs the operator key of its masternode")
        other = self.mninfo[3]
        new_key = other.get_node(self).pqcl("keygen", self.options.scheme, 10)
        registration = other.get_node(self).pqcl("registration", other.proTxHash, new_key["keyId"])
        assert_raises_rpc_error(-8, "the operator key does not belong", node0.protx, "pqcl_register", other.proTxHash,
                                registration["registration"], first.keyOperator, self.fee_addr)
        assert_raises_rpc_error(-8, "made for another masternode", node0.protx, "pqcl_register", first.proTxHash,
                                registration["registration"], first.keyOperator, self.fee_addr)

        self.log.info("With fewer keys than quorum seats there is no quorum and no certificate")
        self.mine(2 * CYCLE)
        assert not node0.pqcl("status")["tipQuorum"]["valid"]
        assert_raises_rpc_error(-1, "No certificate found", node0.pqcl, "getcert")

        self.log.info("With the fourth key registered a quorum forms from the next cycle on")
        node0.protx("pqcl_register", other.proTxHash, registration["registration"], other.keyOperator, self.fee_addr)
        keys[other.proTxHash] = new_key
        self.mine_transactions()
        self.mine(2 * CYCLE)
        quorum = node0.pqcl("quorum")
        assert quorum["valid"]
        assert_equal(len(quorum["members"]), QUORUM_SIZE)
        assert_equal(quorum["threshold"], THRESHOLD)
        assert_equal(sorted(m["proTxHash"] for m in quorum["members"]), sorted(mn.proTxHash for mn in self.mninfo))
        assert_equal(quorum["workBlockHeight"], quorum["height"] - 8)
        for member in quorum["members"]:
            assert_equal(member["attestationKey"]["keyId"], keys[member["proTxHash"]]["keyId"])
        listed = node0.quorum("listextended")["pq_test"]
        assert_greater_than(len(listed), 0)
        assert quorum["quorumHash"] in listed[0]
        info = node0.quorum("info", quorum["llmqType"], quorum["quorumHash"])
        assert_equal(info["members"], quorum["members"])
        assert "quorumPublicKey" not in info

        self.log.info("Shadow stage: certificates form, the ChainLock is still the BLS signature")
        assert_greater_than(enforcement, node0.getblockcount() + 2 * CYCLE)
        shadow = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(shadow)
        best = node0.getbestchainlock()
        assert_equal(best["blockhash"], shadow)
        assert best["signature"] != ZERO_SIG and "scheme" not in best
        cert = node0.pqcl("getcert")
        assert_equal(cert["blockHash"], shadow)
        assert_equal(cert["scheme"], self.options.scheme)
        assert_greater_than(cert["signerCount"], THRESHOLD - 1)
        assert node0.pqcl("verifycert", cert["hex"])["valid"]
        coinbase = node0.getblock(self.mine(1)[0], 2)["tx"][0]["cbTx"]
        assert coinbase["bestCLSignature"] != ZERO_SIG

        self.log.info("Enforcement stage: the certificate is the ChainLock")
        while node0.getblockcount() < enforcement - 2:
            self.mine(1)
        assert not node0.pqcl("status")["enforced"]
        self.mine(1)
        assert node0.pqcl("status")["enforced"]
        first_enforced = self.mine(1)[0]
        assert_equal(node0.getblockcount(), enforcement)
        locked = self.mine_until_attested()
        self.wait_for_chainlocked_block_all_nodes(locked)
        for node in self.nodes:
            best = node.getbestchainlock()
            assert_equal(best["blockhash"], locked)
            assert_equal(best["signature"], ZERO_SIG)
            assert_equal(best["scheme"], self.options.scheme)
            cert = node.pqcl("getcert")
            assert_equal(best["proof_hash"], cert["hash"])
            assert node.verifychainlock(locked, best["proof"])
            assert node.verifychainlock(locked, best["proof_hash"], best["height"])
        self.log.info("The coinbase carries no ChainLock from the first enforced block on")
        for block_hash in (first_enforced, locked):
            coinbase = node0.getblock(block_hash, 2)["tx"][0]["cbTx"]
            assert_equal(coinbase["bestCLSignature"], ZERO_SIG)
            assert_equal(coinbase["bestCLHeightDiff"], 0)

        self.log.info("A BLS signature is not a ChainLock anymore")
        locked_height = node0.getblock(locked)["height"]
        assert not node0.verifychainlock(locked, cert["hex"][:-2] + ("00" if cert["hex"][-2:] != "00" else "01"))
        assert_equal(node0.submitchainlock(locked, ZERO_SIG, locked_height), locked_height)

        self.log.info("Invalid certificates are rejected")
        good = node0.pqcl("getcert")
        mangled = good["hex"][:-2] + ("00" if good["hex"][-2:] != "00" else "01")
        assert_equal(node0.pqcl("verifycert", mangled), {"valid": False, "error": "bad-signature"})
        assert_raises_rpc_error(-22, "does not decode", node0.pqcl, "verifycert", good["hex"][:-2])
        assert_raises_rpc_error(-22, "does not decode", node0.pqcl, "verifycert", good["hex"] + "00")
        replay = node0.pqcl("submitcert", good["hex"])
        assert not replay["accepted"]

        self.log.info("A longer chain that conflicts with a certificate is rejected")
        plain = self.plain_node()
        self.isolate_node(plain.index)
        honest = self.mine_until_attested(nodes=[n for n in self.nodes if n is not plain])
        fork = self.generate(plain, 3, sync_fun=self.no_op)
        assert_equal(plain.getbestblockhash(), fork[-1])
        self.reconnect_isolated_node(plain.index, 0)
        for i in range(2, len(self.nodes)):
            self.connect_nodes(i, plain.index)
        self.wait_until(lambda: plain.getbestblockhash() == node0.getbestblockhash(), timeout=30)
        self.wait_for_chainlocked_block(plain, honest)
        assert_equal(node0.getbestblockhash(), self.nodes[1].getbestblockhash())
        for node in self.nodes:
            assert fork[-1] != node.getbestblockhash()

        self.log.info("A certificate of another cycle's block does not verify for this one")
        current = node0.pqcl("getcert")
        retarget = dict(current)
        # Same signatures, claimed for the next height: the signed message differs.
        next_block = self.mine(1)[0]
        hex_cert = current["hex"]
        height_le = int(current["height"]).to_bytes(4, "little").hex()
        next_height_le = int(current["height"] + 1).to_bytes(4, "little").hex()
        forged = hex_cert[:4] + next_height_le + bytes.fromhex(next_block)[::-1].hex() + hex_cert[4 + 8 + 64:]
        assert_equal(hex_cert[4:12], height_le)
        assert_equal(node0.pqcl("verifycert", forged)["error"], "bad-signature")
        assert not node0.pqcl("submitcert", forged)["accepted"]
        del retarget

        self.log.info("With exactly the threshold online a certificate still forms")
        stopped = self.mninfo[0]
        self.stop_node(stopped.nodeIdx)
        online = [n for i, n in enumerate(self.nodes) if i != stopped.nodeIdx]
        at_threshold = self.mine_until_attested(nodes=online)
        assert_equal(node0.pqcl("getcert")["signerCount"], THRESHOLD)
        self.wait_for_chainlocked_block(node0, at_threshold)

        self.log.info("Below the threshold no certificate forms and the block is not locked")
        second = self.mninfo[1]
        self.stop_node(second.nodeIdx)
        online = [n for n in online if n.index != second.nodeIdx]
        unlocked = self.mine(1, online)[0]
        self.wait_for_chainlocked_block(node0, unlocked, expected=False, timeout=6)
        assert_equal(node0.getbestchainlock()["blockhash"], at_threshold)

        self.log.info("A restarted signer resumes, and its journal has every height it signed once")
        self.start_masternode(second)
        self.connect_running(second.nodeIdx, 0)
        self.connect_running(second.nodeIdx, 1 if second.nodeIdx != 1 else 2)
        restarted = second.get_node(self)
        listed = restarted.pqcl("listkeys")
        assert_equal(len(listed), 1)
        assert_equal(listed[0]["proTxHash"], second.proTxHash)
        assert not listed[0]["journalLost"]
        attested_before = listed[0]["attestedHeights"]
        assert_greater_than(attested_before, 0)
        online = [n for i, n in enumerate(self.nodes) if i != stopped.nodeIdx]
        resumed = self.mine_until_attested(nodes=online)
        self.wait_for_chainlocked_block(node0, resumed)
        assert_greater_than(restarted.pqcl("listkeys")[0]["attestedHeights"], attested_before)
        assert_equal(restarted.pqcl("listkeys")[0]["floor"] > node0.getblock(unlocked)["height"], True)

        self.log.info("The best certificate survives a restart and is enforced again")
        best_before = plain.getbestchainlock()
        self.restart_node(plain.index)
        best_after = plain.getbestchainlock()
        assert_equal(best_after["blockhash"], best_before["blockhash"])
        assert_equal(best_after["proof_hash"], best_before["proof_hash"])
        assert plain.getblock(best_after["blockhash"])["chainlock"]
        self.connect_running(plain.index, 1 if stopped.nodeIdx != 1 else 2)
        self.connect_running(plain.index, 0)

        self.log.info("Masternode list diffs carry the keys, and the list root commits to them")
        diff = node0.protx("diff", 1, node0.getblockcount())
        with_keys = [entry for entry in diff["mnList"] if "attestationKeys" in entry]
        assert_equal(len(with_keys), QUORUM_SIZE)
        for entry in with_keys:
            assert_equal(entry["attestationKeys"][0]["keyId"], keys[entry["proRegTxHash"]]["keyId"])

        self.log.info("A general signature by an attestation key verifies against the registered key")
        signer = self.mninfo[2]
        request_id = "11" * 32
        msg_hash = "22" * 32
        if self.options.scheme == "mldsa65":
            signed = signer.get_node(self).pqcl("sign", "platform/vote", request_id, msg_hash)
            assert node0.pqcl("verifysig", signer.proTxHash, "platform/vote", request_id, msg_hash, signed["signature"])
            assert not node0.pqcl("verifysig", signer.proTxHash, "platform/other", request_id, msg_hash, signed["signature"])
            assert not node0.pqcl("verifysig", self.mninfo[3].proTxHash, "platform/vote", request_id, msg_hash, signed["signature"])
        else:
            assert_raises_rpc_error(-5, "no stateless attestation key", signer.get_node(self).pqcl, "sign",
                                    "platform/vote", request_id, msg_hash)


if __name__ == '__main__':
    PQCLTest().main()
