#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Nothing of the p384tvrf deployment is valid where it cannot activate, or before it has.

Every new form (a transaction type, a payload version, a quorum type, a flag, a message) is
offered to two nodes, as a transaction for the mempool and inside a block:

- node 0 runs a network on which the deployment cannot activate, as mainnet and testnet do
  in this build. Its answers are compared with a table. Run with P384_DORMANT_DEVELOP=1 and
  DASHD pointing at a build of the branch's base, the same table is compared with what that
  build answers: the two then answer alike.
- node 1 runs a network on which the deployment is scheduled and far from active. There the
  forms are known to the parser, and every one of them must still be refused.
"""

import copy
import os
from io import BytesIO

from test_framework.messages import (
    CBlock,
    CFinalCommitmentPayload,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    msg_generic,
    msg_isdlock,
    ser_compact_size,
    ser_uint256,
    hash256,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

DEVELOP = os.environ.get("P384_DORMANT_DEVELOP") == "1"
LLMQ_P384_CHAINLOCKS = 120
P384_AUTH_FLAG = 0x100


class P384DormantTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # one masternode, so that a transaction for a masternode gets as far as the check of who signed it
        if DEVELOP:
            self.set_dash_test_params(2, 1, [[], []])
        else:
            # scheduled, and not active within this test
            scheduled = ["-vbparams=p384tvrf:0:999999999999:100000:10:8:6:5:0", "-p384tvrfdelays=8:16:40:12:80:1"]
            self.set_dash_test_params(3, 1, [[], scheduled, []])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def spend(self, n_type, payload):
        """A funded and signed special transaction of the given type. `payload` may be a function of the hash of its inputs."""
        node = self.nodes[0]
        utxo = self.coins.pop()
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = n_type
        tx.vin = [CTxIn(COutPoint(int(utxo['txid'], 16), utxo['vout']))]
        tx.vout = [CTxOut(int(utxo['amount'] * COIN) - 10000, bytes.fromhex(utxo['scriptPubKey']))]
        tx.vExtraPayload = payload(hash256(tx.vin[0].prevout.serialize())) if callable(payload) else payload
        return node.signrawtransactionwithwallet(tx.serialize().hex())['hex']

    def bare(self, n_type, payload, vout=None):
        """A special transaction without inputs, as quorum commitments, EHF signals and asset unlocks are"""
        tx = CTransaction()
        tx.nVersion = 3
        tx.nType = n_type
        tx.vout = vout or []
        tx.vExtraPayload = payload
        return tx.serialize().hex()

    def in_block(self, node, tx_hex=None, coinbase_payload=None, hashed_payload_bytes=None):
        """What the node says to the next block of the chain with a transaction added or its coinbase payload replaced.
        With `hashed_payload_bytes` the transaction's id covers only that much of its payload."""
        block = copy.deepcopy(self.template)
        if tx_hex is not None:
            tx = CTransaction()
            tx.deserialize(BytesIO(bytes.fromhex(tx_hex)))
            tx.rehash()
            if hashed_payload_bytes is not None:
                stable = copy.deepcopy(tx)
                stable.vExtraPayload = tx.vExtraPayload[:hashed_payload_bytes]
                tx.sha256 = uint256_from_str(hash256(stable.serialize()))
            block.vtx.append(tx)
        if coinbase_payload is not None:
            block.vtx[0].vExtraPayload = coinbase_payload
            block.vtx[0].rehash()
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        height = node.getblockcount()
        reason = node.submitblock(block.serialize().hex())
        assert reason is not None
        assert_equal(node.getblockcount(), height)
        return reason

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 10)
        self.coins = [c for c in node.listunspent() if c['amount'] >= 1][:12]
        assert len(self.coins) >= 10

        # The next block as the node makes it, taken back: the forms are added to copies of it
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        made = self.generate(node, 1)[0]
        self.template = CBlock()
        self.template.deserialize(BytesIO(bytes.fromhex(node.getblock(made, 0))))
        for n in self.nodes:
            n.invalidateblock(made)
            assert_equal(n.getbestblockhash(), tip)
        cbtx = self.template.vtx[0].vExtraPayload
        assert_equal(int.from_bytes(cbtx[:2], 'little'), 3)

        junk = bytes(range(1, 97))
        # the generator of G2: a BLS signature that parses
        bls_sig = bytes.fromhex("93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
                                "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8")
        some_hash = bytes.fromhex(tip)[::-1]
        quorum_base = int(node.getblockhash(height - 1 - (height - 1) % 24), 16)

        def null_commitment(llmq_type, version, p384_form):
            qc = CFinalCommitmentPayload()
            qc.nVersion = 1
            qc.nHeight = height
            qc.commitment.nVersion = version
            qc.commitment.llmqType = llmq_type
            qc.commitment.quorumHash = quorum_base
            qc.commitment.signers = [False] * 3
            qc.commitment.validMembers = [False] * 3
            payload = qc.serialize()
            if p384_form:
                # after the two member sets: no verification vector, no certificate, no member signatures
                head = 2 + 4 + 2 + 1 + 32 + 2 + 2
                payload = payload[:head] + b'\x00\x00\x00'
            return self.bare(6, payload)

        # ProUpServTx and ProUpRevTx of a masternode that does not exist, with the flag in the version
        flagged_service = (2 | P384_AUTH_FLAG).to_bytes(2, 'little') + junk[:32] + junk
        # the revocation is well formed, for the masternode of this network, with a signature that is none
        protx_hash = bytes.fromhex(self.mninfo[0].proTxHash)[::-1]

        def flagged_revoke(inputs_hash):
            return (2 | P384_AUTH_FLAG).to_bytes(2, 'little') + protx_hash + (1).to_bytes(2, 'little') + inputs_hash + junk
        forms = {
            # name: (transaction, expected in the mempool, expected in a block) where the deployment cannot activate
            "transaction type 18": (self.spend(18, (1).to_bytes(2, 'little') + junk[:32] + junk[:49] + junk[:32] + junk + junk),
                                    "bad-txns-type", "bad-txns-type"),
            "EHF signal version 2": (self.bare(7, bytes([2, 28]) + some_hash + bls_sig),
                                     "bad-mnhf-version", "bad-mnhf-version"),
            # a signal for the bit this deployment uses: an unassigned bit on this network, so it gets as far as its quorum
            "EHF signal for bit 16": (self.bare(7, bytes([1, 16]) + some_hash + bls_sig),
                                      "bad-mnhf-missing-quorum", "bad-mnhf-missing-quorum"),
            "commitment of type 120, as a BLS one": (null_commitment(LLMQ_P384_CHAINLOCKS, 3, False),
                                                     "qc-not-allowed", "bad-qc-commitment-type"),
            # version 3 has a scheme id and a proof of any length where the BLS signature was
            "asset unlock version 3": (self.bare(9, bytes([3]) + (7).to_bytes(8, 'little') + (1000).to_bytes(4, 'little') +
                                                 (height).to_bytes(4, 'little') + some_hash + bytes([1, 200]) + junk + junk + junk[:8],
                                                 [CTxOut(COIN, bytes.fromhex(self.coins[0]['scriptPubKey']))]),
                                       "bad-assetunlocktx-payload", "bad-assetunlocktx-payload"),
            "ProUpServTx with the P-384 flag": (self.spend(2, flagged_service), "bad-protx-payload", "bad-protx-payload"),
            "ProUpRevTx with the P-384 flag": (self.spend(4, flagged_revoke), "bad-protx-payload", "bad-protx-payload"),
        }
        self.log.info("Where the deployment cannot activate, every form gets the answer the base gives")
        answers = {}
        for name, (tx, _, _) in forms.items():
            answers[name] = (node.testmempoolaccept([tx])[0]['reject-reason'], self.in_block(node, tx))
            self.log.info(f"  {name}: mempool {answers[name][0]}, block {answers[name][1]}")
        # coinbase payload version 5 as a parser that does not know it reads it: version 4 with another number
        v5_unknown = (5).to_bytes(2, 'little') + cbtx[2:] + ser_uint256(0)
        # and as it is: with the height difference, the output and the (empty) certificate of the P-384 ChainLock
        v5 = v5_unknown + ser_compact_size(0) + bytes(49) + b'\x00'
        for name, payload, expected_reason in (("coinbase version 5 without its fields", v5_unknown, "bad-cbtx-version"),
                                               ("coinbase version 5", v5, "bad-cbtx-payload")):
            answers[name] = (None, self.in_block(node, coinbase_payload=payload))
            self.log.info(f"  {name}: block {answers[name][1]}")
            forms[name] = (None, None, expected_reason)
        coinbase_forms = {"coinbase version 5 without its fields": v5_unknown, "coinbase version 5": v5}
        assert_equal(answers, {name: (mempool, block) for name, (_, mempool, block) in forms.items()})

        self.log.info("Its messages, its inventory type, its commands and its deployment entry are unknown there")
        peer = node.add_p2p_connection(P2PInterface())
        for name in (b"p384clsig", b"qbp384sigs", b"mnauthp384"):
            peer.send_message(msg_generic(name, junk))
        peer.send_message(msg_isdlock(nVersion=2, inputs=[COutPoint(1, 0)], txid=2, cycleHash=int(tip, 16), sig=junk))
        peer.sync_with_ping()
        assert peer.is_connected
        assert_raises_rpc_error(-32601, "Method not found", node.p384, "generate")
        assert 'p384tvrf' not in node.getdeploymentinfo()['deployments']
        assert all('p384' not in name for name in node.quorum('list'))
        node.disconnect_p2ps()
        if DEVELOP:
            return

        self.log.info("Where the deployment is scheduled and not active, every form is refused in a block")
        scheduled = self.nodes[1]
        assert_equal(scheduled.getbestblockhash(), tip)
        assert_equal(scheduled.getdeploymentinfo()['deployments']['p384tvrf']['active'], False)
        forms["commitment of type 120"] = (null_commitment(LLMQ_P384_CHAINLOCKS, 5, True), None, "bad-qc-commitment-type")
        expected = {
            "transaction type 18": "bad-protx-p384-inactive",
            "EHF signal version 2": "bad-mnhf-payload",
            "EHF signal for bit 16": "bad-mnhf-non-ehf",
            "commitment of type 120, as a BLS one": "bad-qc-commitment-type",
            # the commitment in the form of the type, which the rules on commitment counts let through
            "commitment of type 120": "bad-qc-commitment-type",
            # known to the parser, with an id that covers its payload up to the fee, and too early
            "asset unlock version 3": "bad-assetunlocktx-version",
            "ProUpServTx with the P-384 flag": "bad-protx-payload",
            # parsed, the masternode found, and refused for the stage
            "ProUpRevTx with the P-384 flag": "bad-protx-payload",
            "coinbase version 5 without its fields": "bad-cbtx-payload",
            "coinbase version 5": "bad-cbtx-version",
        }
        refused = {}
        for name, (tx, _, _) in forms.items():
            # version, index and fee: what the id of an asset unlock covers where version 3 is known
            hashed = 1 + 8 + 4 if name == "asset unlock version 3" else None
            refused[name] = self.in_block(scheduled, tx, coinbase_payload=coinbase_forms.get(name), hashed_payload_bytes=hashed)
            self.log.info(f"  {name}: block {refused[name]}")
        assert_equal(refused, expected)


if __name__ == '__main__':
    P384DormantTest().main()
