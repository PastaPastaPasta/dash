"""The pages over answers recorded from the regtest network of e2e/ (5 masternodes with every key,
quorums on BLS24-509, certificates). e2e/test_e2e.py --tape writes the two fixtures:

  network.json.gz         everything the explorer asked the node, with certificates enforced
  network-shadow.json.gz  what it asked about masternodes, quorums and finality one stage earlier,
                          when certificates formed beside the ChainLocks of the quorums

e2e/test_devnet.py --tape writes two more, from a network in the devnet's state (no attestation key,
certificates never enforced): devnet-preswitch.json.gz before the switch to BLS24-509 and
devnet-switched.json.gz after it.

Every value these pages show is checked against the recorded answer it came from."""

import json
import os
import unittest

from support import FIXTURES, ReplayNode, load
from test_web import WebCase

from pqexplorer.rpc import record_key

LABELS = {"shrincs": "SHRINCS", "slhdsa": "SLH-DSA-SHA2-128s", "hybrid": "Hybrid: secp256k1 + SHRINCS", "fallback": "secp256k1",
          "mldsa": "ML-DSA-44"}


class TapeCase(WebCase):
    fixture = "network.json.gz"

    @classmethod
    def make_rpc(cls):
        recorded = load(cls.fixture)
        return ReplayNode(recorded["tape"]), recorded["objects"]

    def has(self, page, *needles):
        for needle in needles:
            self.assertIn(needle, page)


class EnforcedStageTest(TapeCase):
    def test_finality_by_certificate(self):
        best = self.rpc.call("getbestchainlock")
        status = self.rpc.call("pqcl", "status")
        committee = status["chainlocksQuorum"]
        cert = self.rpc.call("pqcl", "getcert", best["height"])
        self.assertEqual((best["proof_scheme"], set(best["signature"])), ("mldsa65", {"0"}))
        needed = f"{cert['signerCount']} signers, {committee['threshold']} needed"
        self.has(self.page("/"), f"Best ChainLock {best['height']:,} ML-DSA-65 certificate", "Masternodes 5 5 with lattice keys, 5 on BLS24-509")
        self.has(self.page(f"/block/{best['height']}"), f"ChainLocked ML-DSA-65 certificate · {needed}", f"Signer bitmap {cert['signers']}",
                 f"Certificate ML-DSA-65 {needed} of {committee['size']} members", f"Certificate hash {cert['hash'][:16]}",
                 "Best ChainLock in coinbase none")
        page = self.page("/network")
        self.has(page, f"Best ChainLock block {best['height']:,} ML-DSA-65 certificate", "Enforced: certificates are the ChainLock",
                 f"{committee['size']} members, {committee['threshold']} signatures needed, new every {committee['cycleLength']} blocks",
                 f"Enforced from {status['stages']['enforcementHeight']:,}", f"Registered attestation keys {status['registeredKeys']}")
        # a block of the stage before is locked by a quorum's signature, which a later coinbase carries
        earlier = status["stages"]["enforcementHeight"] - 30
        self.has(self.page(f"/block/{earlier}"), "ChainLocked BLS24-509 quorum", "Best ChainLock in coinbase block")
        # and one from before the switch by a quorum on BLS12-381
        switch = self.rpc.call("getdeploymentinfo")["deployments"]["bls24"]["signing_height"]
        self.has(self.page(f"/block/{switch - 40}"), "ChainLocked BLS12-381 quorum")

    def test_deployments_and_quorums(self):
        deployments = self.rpc.call("getdeploymentinfo")["deployments"]
        page = self.page("/network")
        self.has(page, f"Signing on BLS24-509 from block {deployments['bls24']['signing_height']:,}", "Conditions met yes",
                 f"pqmn Lattice masternode keys Active {deployments['pqmn']['height']:,}",
                 f"pqcl ChainLock certificates Active {deployments['pqcl']['height']:,}",
                 f"bls24 Quorums on BLS24-509 Active {deployments['bls24']['height']:,}",
                 f"pq Post-quantum outputs, witness section and Bech32m addresses Active {deployments['pq']['height']:,}")
        for name, entries in self.rpc.call("quorum", "listextended").items():
            if entries:
                curve = "ML-DSA-65 attestation" if name.startswith("pq_") else "BLS24-509" if name.endswith("_bls24") else "BLS12-381"
                self.has(page, f"{name} {curve} {len(entries)} active")
                for entry in entries:
                    quorum_hash, quorum = next(iter(entry.items()))
                    self.has(page, f"{quorum_hash[:8]}…{quorum_hash[-7:]} {quorum['creationHeight']:,} {quorum['numValidMembers']} {quorum['healthRatio']}")

    def test_masternodes_and_their_keys(self):
        listed = self.rpc.call("protx", "list", "registered", True)
        self.assertEqual(sorted(mn["proTxHash"] for mn in listed), sorted(self.objects["masternodes"]))
        page = self.page("/masternodes")
        self.has(page, f"Registered {len(listed)}", f"Lattice keys {len(listed)}", f"BLS24-509 operator key {len(listed)}", f"Attestation key {len(listed)}")
        self.assertEqual(page.count("Lattice: owner, voting, operator"), len(listed))
        self.assertEqual(page.count("Attestation ML-DSA-65"), len(listed))
        for mn in listed:
            state = mn["state"]
            self.has(self.page(f"/masternode/{mn['proTxHash']}"), mn["proTxHash"], "Valid",
                     f"BLS12-381 BLS12-381 {state['pubKeyOperator'][:16]}", f"BLS24-509 BLS24-509 {state['pubKeyOperatorBls24'][:16]}",
                     f"{len(state['pubKeyOperatorBls24']) // 2} bytes",
                     f"Owner key ML-DSA-65 key id {state['pq']['ownerKeyId'][:16]}", f"Voting key ML-DSA-44 key id {state['pq']['votingKeyId'][:16]}",
                     f"Operator key ML-DSA-65 key id {state['pq']['operatorKeyId'][:16]}", f"Withdrawal address {state['pq']['withdrawalAddress']}",
                     f"Scheme ML-DSA-65 Key id {state['attestationKeys'][0]['keyId'][:16]}",
                     f"Registered at block {state['attestationKeys'][0]['registeredHeight']:,}", f"Collateral address {mn['collateralAddress']}",
                     *([f"Payout address {p['address']} {p['reward'] / 100:g}% of the owner's payout" for p in state["payouts"]]
                       if "payouts" in state else [f"Payout address {state['payoutAddress']}"]))
        # the masternode that updated its service has the newer form of the state, with a list of payouts
        self.assertEqual(sorted("payouts" in mn["state"] for mn in listed), [False] * (len(listed) - 1) + [True])

    def test_new_special_transactions(self):
        expect = {"13": ("Attestation key update payload", "ProUpAttTx", "attestationKey", "scheme mldsa65"),
                  "17": ("BLS24-509 operator key update payload", "ProUpBls24Tx", "authorizedBy operator", "pubKeyOperatorBls24"),
                  "19": ("Lattice key registration payload", "ProUpPqTx", "role owner", "role voting", "role operator", "withdrawalAddress")}
        for tx_type, needles in expect.items():
            block_hash = self.app.db().execute("SELECT b.hash FROM txs t JOIN blocks b ON b.height = t.height WHERE t.txid = ?",
                                               (self.objects["special"][tx_type],)).fetchone()[0]
            tx = self.rpc.call("getrawtransaction", self.objects["special"][tx_type], True, block_hash)
            self.assertEqual(tx["type"], int(tx_type))
            self.has(self.page(f"/tx/{tx['txid']}"), *needles, f"type {tx_type}, {tx['extraPayloadSize']:,} bytes", f"proTxHash {tx[next(k for k in tx if k.startswith('proUp'))]['proTxHash'][:16]}")
        update = self.objects["update_service"]
        self.has(self.page(f"/tx/{update['txid']}"), "Masternode service update payload", f"proTxHash {update['proTxHash'][:16]}")

    def test_post_quantum_spends_of_every_key_type(self):
        pq = self.objects["pq"]
        for kind, txid in pq["spends"].items():
            tx = self.rpc.call("getrawtransaction", txid, True, pq["spend_block"])
            base = (tx["weight"] - tx["size"]) // 3
            self.has(self.page(f"/tx/{txid}"), f"Signed by {LABELS[kind]}", f"Without witness {base:,} B", f"Witness {tx['size'] - base:,} B",
                     f"Virtual size {tx['vsize']:,}", f"Weight {tx['weight']:,}", "Confirmed", "ChainLocked")
            self.has(self.page(f"/address/{pq['addresses'][kind]}"), "Post-quantum address", "Received 10.00", "Sent 10.00")
        self.has(self.page(f"/address/{pq['onward']}"), "Balance 29.95", "Unspent outputs (5)")
        # the faucet's payment from a post-quantum output of its own
        self.has(self.page(f"/tx/{self.objects['faucet_txid']}"), "Signed by ML-DSA-44", "1.00 tDASH", "Confirmed")
        block = self.rpc.call("getblock", pq["spend_block"], 1)
        self.has(self.page(f"/block/{block['height']}"), f"Without witnesses {block['strippedsize']:,} B",
                 f"Witnesses {block['size'] - block['strippedsize']:,} B", f"Payload version {block['cbTx']['version']}",
                 f"Extensions {block['cbTx']['extensions']}", f"BLS24-509 switch height {block['cbTx']['bls24SwitchHeight']:,}")

    def test_zz_every_answer_came_from_the_tape(self):
        for path in ("/", "/blocks", "/pq", "/mempool", "/masternodes", "/network"):
            self.page(path)
        self.assertEqual(self.rpc.missing, [])


class ShadowStageTest(TapeCase):
    """One stage earlier: only what the node says of itself, over an index that is still empty"""
    fixture = "network-shadow.json.gz"
    index = False

    def test_finality_by_a_quorum_on_bls24_509_with_certificates_beside(self):
        best = self.rpc.call("getbestchainlock")
        status = self.rpc.call("pqcl", "status")
        self.assertEqual(best["scheme"], 1)
        self.assertNotIn("proof_scheme", best)
        self.assertEqual(len(best["signature"]), 128)
        page = self.page("/network")
        cert = status["bestCertificate"]
        self.has(page, f"Best ChainLock block {best['height']:,} BLS24-509 quorum", "Signature 64 B",
                 f"Best certificate block {cert['height']:,} ML-DSA-65 certificate · {cert['signerCount']} signers, {status['chainlocksQuorum']['threshold']} needed",
                 "Shadow: certificates form beside quorum ChainLocks", f"Enforced from {status['stages']['enforcementHeight']:,}")
        self.has(self.page("/"), f"Best ChainLock {best['height']:,} BLS24-509 quorum", "Height none")
        self.has(self.page("/masternodes"), "Lattice: owner, voting, operator", "BLS24-509", "Attestation ML-DSA-65")


class ActivationByOptionsTest(TapeCase):
    """The post-quantum outputs scheduled on a network that already runs (answers recorded by the lane that
    ran that sequence): before the option, locked in, active"""
    fixture = "network-shadow.json.gz"
    index = False

    def show(self, deployments, pqinfo):
        with open(os.path.join(FIXTURES, "stage-d-deployments.json")) as f:
            answers = json.load(f)["answers"]
        self.rpc.tape[f"getdeploymentinfo-{record_key('getdeploymentinfo', ())}"] = {"result": answers[deployments], "error": None}
        self.rpc.tape[f"getpqinfo-{record_key('getpqinfo', ())}"] = {"result": answers[pqinfo], "error": None}
        self.app.node.cache.entries.clear()
        return self.page("/network"), answers[deployments]

    def test_before_locked_in_and_active(self):
        page, _ = self.show("getdeploymentinfo before the option", "getpqinfo before the option")
        self.has(page, "pq Post-quantum outputs, witness section and Bech32m addresses Not scheduled", "Post-quantum outputs not active")
        page, answer = self.show("getdeploymentinfo with the option, before the height", "getpqinfo before the option")
        self.assertEqual(answer["deployments"]["pq"]["bip9"]["status"], "locked_in")
        self.has(page, f"pq Post-quantum outputs, witness section and Bech32m addresses Locked in not before "
                       f"{answer['deployments']['pq']['bip9']['min_activation_height']:,}",
                 f"Grace period after a retirement {answer['pq_retirement']['grace']} blocks")
        page, answer = self.show("getdeploymentinfo active", "getpqinfo active")
        self.has(page, f"pq Post-quantum outputs, witness section and Bech32m addresses Active {answer['deployments']['pq']['height']:,}",
                 "Post-quantum outputs active", "ECDSA retired no", "Largest witness 100.0 kB standard up to 25,000 B")


class DevnetTapes:
    """A network in the devnet's state: certificates active, no masternode with an attestation key, no enforcement"""
    index = False

    def no_certificates(self, best, curve):
        status = self.rpc.call("pqcl", "status")
        self.assertEqual((status["active"], status["registeredKeys"], status["enforced"], status["stages"]["enforcementHeight"]), (True, 0, False, None))
        page = self.page("/network")
        self.has(page, "Active, no certificates: no masternode has registered an attestation key", "Enforced from not scheduled",
                 "Registered attestation keys 0", f"Best ChainLock block {best['height']:,} {curve} quorum")
        self.assertNotIn("Shadow", page)
        self.assertNotIn("Best certificate", page)
        self.has(self.page("/"), f"Best ChainLock {best['height']:,} {curve} quorum")
        return page

    def test_zz_every_answer_came_from_the_tape(self):
        for path in ("/", "/network"):
            self.page(path)
        self.assertEqual(self.rpc.missing, [])


class DevnetBeforeTheSwitchTest(DevnetTapes, TapeCase):
    fixture = "devnet-preswitch.json.gz"

    def test_no_certificates_and_the_switch_to_come(self):
        best = self.rpc.call("getbestchainlock")
        self.assertEqual(best["scheme"], 0)
        switch = self.rpc.call("getdeploymentinfo")["deployments"]["bls24"]["bls24_switch"]
        self.has(self.no_certificates(best, "BLS12-381"), "Signing on BLS24-509 not decided yet",
                 f"Masternodes with a key {switch['masternodes_registered']} of {switch['masternodes_valid']}", "Conditions met not yet")


class DevnetAfterTheSwitchTest(DevnetTapes, TapeCase):
    fixture = "devnet-switched.json.gz"

    def test_no_certificates_after_the_switch(self):
        best = self.rpc.call("getbestchainlock")
        self.assertEqual(best["scheme"], 1)
        signing = self.rpc.call("getdeploymentinfo")["deployments"]["bls24"]["signing_height"]
        self.has(self.no_certificates(best, "BLS24-509"), f"Signing on BLS24-509 from block {signing:,}", "Conditions met yes")

if __name__ == "__main__":
    unittest.main()
