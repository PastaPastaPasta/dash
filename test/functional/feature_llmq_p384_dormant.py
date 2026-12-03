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

The table has the forms somebody thought of. The sweep that follows it does not depend on
that. From the source tree it takes every P2P message name, every inventory type, every
special transaction type and every payload size limit, and offers each to a node on a network
where the deployment cannot activate (messages and inventory also to a blocks-only node; each
transaction type with payloads at and around each limit, for the mempool, in a block, and in
a block behind a transaction that is not final). What the node does with each (whether the
peer stays connected, what it is scored, how the message is counted, whether the object is
asked for, the reject reason, the status of the block's chain tip) is compared with what a
build of the branch's base did: test/functional/data/p384_dormant_reference.json. A name or
type the reference does not have, because the base does not, must get the answer the base
gives to one it does not know.

The reference is written by this test, run against the base:
  P384_DORMANT_DEVELOP=1 P384_DORMANT_WRITE=1 DASHD=<dashd of the base> DASHCLI=<its dash-cli> <this test>
Without P384_DORMANT_WRITE that run compares the base with the reference instead.
"""

import copy
import hashlib
import json
import os
import re
from io import BytesIO

from test_framework.messages import (
    CBlock,
    CFinalCommitmentPayload,
    CInv,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    msg_generic,
    msg_getdata,
    msg_inv,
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
WRITE_REFERENCE = DEVELOP and os.environ.get("P384_DORMANT_WRITE") == "1"
# what stands for a message name, an inventory type and a transaction type that nobody knows
UNKNOWN_MESSAGE = "zzunknown"
UNKNOWN_TYPE = 250
LLMQ_P384_CHAINLOCKS = 120
P384_AUTH_FLAG = 0x100


class P384DormantTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # one masternode, so that a transaction for a masternode gets as far as the check of who signed it
        # (the node before the masternode is started again for the sweep, as a node that relays no transactions)
        if DEVELOP:
            self.set_dash_test_params(3, 1, [[], [], []])
        else:
            # scheduled, and not active within this test
            scheduled = ["-vbparams=p384tvrf:0:999999999999:100000:10:8:6:5:0", "-p384tvrfdelays=8:16:40:12:80:1"]
            self.set_dash_test_params(4, 1, [[], scheduled, [], []])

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
            self.test_sweep()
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
        self.test_sweep()

    # ---- the sweep ----

    def source(self, *path):
        with open(os.path.join(self.config["environment"]["SRCDIR"], *path), encoding='utf8') as f:
            return f.read()

    def probe(self, node, send, name=None):
        """A fresh peer sends something. Returns the peer, whether it is still connected, what it
        was scored and, for a message called `name`, the name its bytes were counted under."""
        known = {p['id'] for p in node.getpeerinfo()}
        peer = node.add_p2p_connection(P2PInterface())
        [peer_id] = {p['id'] for p in node.getpeerinfo()} - known
        before = next(p for p in node.getpeerinfo() if p['id'] == peer_id)['bytesrecv_per_msg']
        with open(node.debug_log_path, 'rb') as log:
            log.seek(0, os.SEEK_END)
            send(peer)
            try:
                peer.sync_with_ping(timeout=10)
            except Exception:
                pass
            if not peer.is_connected:
                peer.wait_for_disconnect()
            written = log.read().decode('utf8', errors='replace')
        score = sum(int(to) - int(was) for was, to in re.findall(rf"Misbehaving: peer={peer_id} \((\d+) -> (\d+)\)", written))
        answer = {"connected": peer.is_connected, "score": score}
        after = [p for p in node.getpeerinfo() if p['id'] == peer_id]
        if name is not None:
            # (a pong is sent by the test's peer anyway, so its own count says nothing)
            now = after[0]['bytesrecv_per_msg'] if after else {}
            answer["counted"] = next((n for n in (name, '*other*') if name != 'pong' and now.get(n, 0) > before.get(n, 0)), None)
        return peer, answer

    def observe(self):
        node = self.nodes[0]
        # a node that relays no transactions, on a network where the deployment cannot activate
        index = 1 if DEVELOP else 2
        blocksonly = self.nodes[index]
        self.restart_node(index, extra_args=self.extra_args[index] + ["-blocksonly"])
        junk = bytes(8)
        seen = {}

        messages = sorted(set(re.findall(r'inline constexpr const char\* \w+\{"(\w+)"\};', self.source('src', 'protocol.h'))))
        assert len(messages) > 60 and "qbp384sigs" in messages and "version" in messages
        seen["messages"] = {}
        for name in messages + [UNKNOWN_MESSAGE]:
            seen["messages"][name] = {}
            for kind, target in (("relay", node), ("blocksonly", blocksonly)):
                _, seen["messages"][name][kind] = self.probe(target, lambda peer: peer.send_message(msg_generic(name.encode(), junk)), name)
                target.disconnect_p2ps()

        inv_types = sorted({int(n) for n in re.findall(r'\bMSG_\w+\s*=\s*(\d+),', self.source('src', 'protocol.h'))})
        assert len(inv_types) > 20 and 120 in inv_types
        seen["inventory"] = {}
        for inv_type in inv_types + [UNKNOWN_TYPE]:
            item = CInv(inv_type, int.from_bytes(hashlib.sha256(b"p384 dormant %d" % inv_type).digest(), 'little'))
            seen["inventory"][str(inv_type)] = {}
            for kind, target in (("relay", node), ("blocksonly", blocksonly)):
                answers = {}
                for message_name, message in (("inv", msg_inv([item])), ("getdata", msg_getdata([item]))):
                    peer, answer = self.probe(target, lambda peer: peer.send_message(message))
                    # whether the node asked for what was announced, and whether it said it does not have what was asked for
                    answer["asked"] = any(i.hash == item.hash for i in getattr(peer.last_message.get("getdata"), "inv", []))
                    answer["notfound"] = "notfound" in peer.last_message
                    answers[message_name] = answer
                    target.disconnect_p2ps()
                seen["inventory"][str(inv_type)][kind] = answers

        tx_types = sorted({int(n) for n in re.findall(r'\bTRANSACTION_\w+\s*=\s*(\d+),', self.source('src', 'primitives', 'transaction.h'))})
        assert len(tx_types) > 10 and 18 in tx_types
        limits = sorted({int(n) for n in re.findall(r'\bMAX_TX_EXTRA_PAYLOAD\w*\s*=\s*(\d+);', self.source('src', 'consensus', 'consensus.h'))})
        assert_equal(limits[0], 10000)
        assert len(limits) >= 2
        sizes = sorted({1} | {limit + d for limit in limits for d in (-1, 0, 1)})
        utxo = self.coins.pop()
        not_final = CTransaction()
        not_final.vin = [CTxIn(COutPoint(0x1234, 0), nSequence=0)]
        not_final.vout = [CTxOut(1000, b'\x51')]
        not_final.nLockTime = 400000000 - 1
        seen["transactions"] = {}
        for tx_type in tx_types + [UNKNOWN_TYPE]:
            for size in sizes:
                tx = CTransaction()
                tx.nVersion = 3
                tx.nType = tx_type
                tx.vin = [CTxIn(COutPoint(int(utxo['txid'], 16), utxo['vout']))]
                tx.vout = [CTxOut(int(utxo['amount'] * COIN) - 100000, bytes.fromhex(utxo['scriptPubKey']))]
                tx.vExtraPayload = bytes(size)
                tx_hex = node.signrawtransactionwithwallet(tx.serialize().hex())['hex']
                seen["transactions"][f"{tx_type}/{size}"] = {
                    "mempool": node.testmempoolaccept([tx_hex])[0].get('reject-reason', 'accepted'),
                    "block": self.block_answer(node, [tx_hex]),
                    "block after a transaction that is not final": self.block_answer(node, [not_final.serialize().hex(), tx_hex]),
                }
        return seen

    def block_answer(self, node, txs):
        """What the node says to the next block with these transactions, and what becomes of the block's chain tip."""
        block = copy.deepcopy(self.template)
        for tx_hex in txs:
            tx = CTransaction()
            tx.deserialize(BytesIO(bytes.fromhex(tx_hex)))
            tx.rehash()
            block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        tip = node.getbestblockhash()
        reason = node.submitblock(block.serialize().hex())
        if node.getbestblockhash() != tip:
            node.invalidateblock(block.hash)
            assert_equal(node.getbestblockhash(), tip)
            reason = "accepted"
        status = [t['status'] for t in node.getchaintips() if t['hash'] == block.hash]
        return [reason, status[0] if status else "absent"]

    def test_sweep(self):
        self.log.info("Every message, inventory type and transaction type of the source tree gets the answer the base gives")
        path = os.path.join(self.config["environment"]["SRCDIR"], 'test', 'functional', 'data', 'p384_dormant_reference.json')
        seen = self.observe()
        counts = {section: len(entries) for section, entries in seen.items()}
        self.log.info(f"  offered: {counts}")
        if WRITE_REFERENCE:
            with open(path, 'w', encoding='utf8') as f:
                json.dump(seen, f, indent=1, sort_keys=True)
                f.write("\n")
            self.log.info(f"  reference written to {path}")
            return
        with open(path, encoding='utf8') as f:
            reference = json.load(f)
        unknown = {"messages": UNKNOWN_MESSAGE, "inventory": str(UNKNOWN_TYPE)}
        differences = []
        for section, entries in seen.items():
            for key, answer in entries.items():
                expected = reference[section].get(key)
                if expected is None:
                    # the base does not know it: the answer it gives to what it does not know
                    stand_in = unknown.get(section) or f"{UNKNOWN_TYPE}/{key.split('/')[1]}"
                    expected = json.loads(json.dumps(reference[section][stand_in]).replace(f'"{UNKNOWN_MESSAGE}"', f'"{key}"'))
                    self.log.info(f"  {section} {key}: not in the reference, compared with {stand_in}")
                if answer != expected:
                    differences.append(f"{section} {key}: {json.dumps(answer, sort_keys=True)} where the base has {json.dumps(expected, sort_keys=True)}")
        for difference in differences:
            self.log.error("  " + difference)
        assert not differences, f"{len(differences)} answers differ from the base's"


if __name__ == '__main__':
    P384DormantTest().main()
