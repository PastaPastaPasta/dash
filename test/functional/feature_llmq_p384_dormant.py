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
- node 1 runs a network on which the deployment is scheduled and far from active. Every form
  gets the same answer there: a block the deployment is not active for is validated as on a
  network without it.

The table has the forms somebody thought of. The sweep that follows it does not depend on
that. From the source tree it takes every P2P message name, every inventory type, every
special transaction type and every payload size limit, and offers each to a node (messages
and inventory also to a blocks-only node; each transaction type with payloads at and around
each limit, for the mempool, in a block, and in a block behind a transaction that is not
final). What the node does with each (whether the peer stays connected, what it is scored,
how the message is counted, whether the object is asked for, the reject reason, the status of
the block's chain tip) is compared with what a build of the branch's base did:
test/functional/data/p384_dormant_reference.json. A name or type the reference does not have,
because the base does not, must get the answer the base gives to one it does not know.

The sweep also offers every message that can carry a P-384 object in the form that carries
one, as large as the form allows (400 valid points or partial evaluations, or as many as fit),
several times over one connection: recovered signatures, InstantSend locks, ChainLocks,
commitments, signature shares and their sessions, DKG messages, quorum data, masternode
authentication, and the transactions and blocks whose payloads have a P-384 form. Besides
the answer, the instructions the node executes for the burst are counted (perf stat, where
it is available) and bounded by what the base spent on the same bytes: nowhere a point is
decompressed for a message the deployment is not active for.

The sweep runs on a node where the deployment cannot activate, and on a node for each state
in which it is configured and not active: defined, started and locked in. All four must give
the base's answers.

The reference is written by this test, run against the base:
  P384_DORMANT_DEVELOP=1 P384_DORMANT_WRITE=1 DASHD=<dashd of the base> DASHCLI=<its dash-cli> <this test>
Without P384_DORMANT_WRITE that run compares the base with the reference instead.
"""

import copy
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import time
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
from test_framework import p384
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
DELAYS = "-p384tvrfdelays=8:16:40:12:80:1"
# The deployment configured and not active, by what getdeploymentinfo calls the state: its start
# far in the future; started with a threshold that this chain does not meet; locked in by the
# blocks of the node itself and not active before a height this test does not reach.
STATES = {
    "defined": ["-vbparams=p384tvrf:999999999998:999999999999:100000:10:8:6:5:0", DELAYS],
    "started": ["-vbparams=p384tvrf:0:999999999999:100000:100:100:100:5:0", DELAYS],
    "locked_in": ["-vbparams=p384tvrf:0:999999999999:100000:10:8:6:5:0", DELAYS],
}
# A valid compressed point, and a partial evaluation with it: what costs a square root to read
POINT = p384.point_to_bytes(p384.G)
EVAL = POINT + b'\x01' * 16 + (1).to_bytes(48, 'big')
MEMBERS = 400
# The instructions a node may execute for a burst: three times what the base did for the same
# bytes, and what it does in the meantime anyway (an idle node: a tenth of a million a second).
# One decompressed point costs 0.6 million, so one per message of the smallest burst (12 messages)
# is more than the allowance, and 400 per message are a thousand times it.
COST_FACTOR = 3
COST_IDLE = 5_000_000


def certificate(signers=MEMBERS):
    bits = bytes([0xff] * (signers // 8)) + (bytes([(1 << (signers % 8)) - 1]) if signers % 8 else b'')
    return ser_compact_size(signers) + bits + EVAL * signers


def bitset(size):
    return ser_compact_size(size) + bytes([0xff] * ((size + 7) // 8))


def h(n):
    return hashlib.sha256(b"p384 dormant heavy %d" % n).digest()


class P384DormantTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        # one masternode, so that a transaction for a masternode gets as far as the check of who signed it
        # (the node before the masternode is started again for the sweep, as a node that relays no transactions)
        if DEVELOP:
            self.set_dash_test_params(3, 1, [[], [], []])
        else:
            # scheduled, and not active within this test; then a node for each state of that
            scheduled = STATES["locked_in"]
            self.state_nodes = {state: 3 + i for i, state in enumerate(STATES)}
            self.set_dash_test_params(7, 1, [[], scheduled, []] + [STATES[state] for state in STATES] + [[]])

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

    def deployment_state(self, node):
        info = node.getdeploymentinfo()['deployments']['p384tvrf']
        assert not info['active']
        return info['bip9']['status_next']

    def reach_states(self):
        """Bring each state node to its state. The node that locks in mines the blocks that signal."""
        locked_in = self.nodes[self.state_nodes["locked_in"]]
        for _ in range(12):
            if self.deployment_state(locked_in) == "locked_in":
                break
            self.generate(locked_in, 10)
        started = self.nodes[self.state_nodes["started"]]
        for _ in range(12):
            if self.deployment_state(started) == "started":
                break
            self.generate(self.nodes[0], 20)
        for state, index in self.state_nodes.items():
            assert_equal(self.deployment_state(self.nodes[index]), state)
            self.log.info(f"  node {index}: p384tvrf is {state}")

    def run_test(self):
        node = self.nodes[0]
        if not DEVELOP:
            self.log.info("The deployment is defined on one node, started on another and locked in on a third")
            self.reach_states()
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
        for name in (b"p384clsig", b"qbp384sigs", b"qp384sesann", b"qp384share", b"mnauthp384"):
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

        self.log.info("Where the deployment is scheduled and not active, every form gets the same answers")
        scheduled = self.nodes[1]
        assert_equal(scheduled.getbestblockhash(), tip)
        assert_equal(scheduled.getdeploymentinfo()['deployments']['p384tvrf']['active'], False)
        refused = {}
        for name, (tx, _, _) in forms.items():
            mempool = None if tx is None else scheduled.testmempoolaccept([tx])[0]['reject-reason']
            refused[name] = (mempool, self.in_block(scheduled, tx, coinbase_payload=coinbase_forms.get(name)))
            self.log.info(f"  {name}: mempool {refused[name][0]}, block {refused[name][1]}")
        assert_equal(refused, answers)
        # the commitment in the form of the type: bytes that are no commitment where the form is not known
        in_its_form = null_commitment(LLMQ_P384_CHAINLOCKS, 5, True)
        assert_equal(self.in_block(scheduled, in_its_form), self.in_block(node, in_its_form))
        self.test_sweep()

    # ---- the sweep ----

    def source(self, *path):
        with open(os.path.join(self.config["environment"]["SRCDIR"], *path), encoding='utf8') as f:
            return f.read()

    def count_instructions(self, node, action):
        """The user-space instructions the node executes while `action` runs, or None without perf.
        All threads but the one that reads the sockets: it checksums what it reads, the same in
        every build, and it spins on the socket of a peer that is being disconnected."""
        if not self.perf:
            action()
            return None
        perf = subprocess.Popen(["perf", "stat", "--per-thread", "-x,", "-e", "instructions:u", "-p", str(node.process.pid)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        time.sleep(0.3)
        try:
            action()
        finally:
            perf.send_signal(signal.SIGINT)
            _, err = perf.communicate()
        counts = [line.split(',') for line in err.splitlines() if 'instructions' in line]
        counts = [int(fields[1]) for fields in counts if len(fields) > 2 and fields[1].isdigit() and not fields[0].startswith("d-net-")]
        return sum(counts) if counts else None

    def probe(self, node, send, name=None, counted_cost=False):
        """A fresh peer sends something. Returns the peer, whether it is still connected, what it
        was scored and, for a message called `name`, the name its bytes were counted under."""
        known = {p['id'] for p in node.getpeerinfo()}
        peer = node.add_p2p_connection(P2PInterface())
        [peer_id] = {p['id'] for p in node.getpeerinfo()} - known
        before = next(p for p in node.getpeerinfo() if p['id'] == peer_id)['bytesrecv_per_msg']
        with open(node.debug_log_path, 'rb') as log:
            log.seek(0, os.SEEK_END)

            def exchange():
                send(peer)
                try:
                    peer.sync_with_ping(timeout=60 if counted_cost else 10)
                except Exception:
                    pass
                if not peer.is_connected:
                    peer.wait_for_disconnect()
            cost = self.count_instructions(node, exchange) if counted_cost else exchange()
            written = log.read().decode('utf8', errors='replace')
        score = sum(int(to) - int(was) for was, to in re.findall(rf"Misbehaving: peer={peer_id} \((\d+) -> (\d+)\)", written))
        answer = {"connected": peer.is_connected, "score": score}
        after = [p for p in node.getpeerinfo() if p['id'] == peer_id]
        if name is not None:
            # (a pong is sent by the test's peer anyway, so its own count says nothing)
            now = after[0]['bytesrecv_per_msg'] if after else {}
            answer["counted"] = next((n for n in (name, '*other*') if name != 'pong' and now.get(n, 0) > before.get(n, 0)), None)
        if counted_cost:
            return peer, answer, cost
        return peer, answer

    def cheapest(self, node, sends, name):
        """The answer to what a fresh peer sends, and the fewest instructions of the times it is
        sent (each time something the node has not seen): the node does other things in the
        meantime, some of them large and seldom."""
        answers, costs = [], []
        for send in sends if self.perf else sends[:1]:
            _, answer, cost = self.probe(node, send, name, counted_cost=True)
            node.disconnect_p2ps()
            answers.append(answer)
            costs.append(cost)
        assert all(answer == answers[0] for answer in answers), answers
        return answers[0], None if None in costs else min(costs)

    def heavy(self, attempt):
        """Every message that can carry a P-384 object, in the form that carries one and as large
        as the form allows: name -> (message name, payload, how many are sent over one connection).
        Each attempt has other transactions: one that was refused is not looked at again."""
        cert = certificate()
        quorum_hash, request_id, msg_hash, protx_hash = h(1), h(2), h(3), h(4)
        tip = bytes.fromhex(self.nodes[0].getbestblockhash())[::-1]
        share = bytes([LLMQ_P384_CHAINLOCKS]) + quorum_hash + (7).to_bytes(2, 'little') + request_id + msg_hash + EVAL
        commitment = ((5).to_bytes(2, 'little') + bytes([LLMQ_P384_CHAINLOCKS]) + quorum_hash + bitset(MEMBERS) + bitset(MEMBERS) +
                      ser_compact_size(MEMBERS) + POINT * MEMBERS + cert + ser_compact_size(MEMBERS) + (b'\x01' * 96) * MEMBERS)
        dkg_head = bytes([LLMQ_P384_CHAINLOCKS]) + quorum_hash + protx_hash
        vector = ser_compact_size(MEMBERS) + POINT * MEMBERS
        payloads = {
            "recovered signature": (b"qsigrec", bytes([LLMQ_P384_CHAINLOCKS]) + quorum_hash + request_id + msg_hash + cert, 20),
            "InstantSend lock version 2": (b"isdlock", bytes([2]) + ser_compact_size(1) + h(5) + bytes(4) + h(6) + tip + cert, 20),
            "ChainLock": (b"p384clsig", (5).to_bytes(4, 'little') + tip + cert, 20),
            "commitment version 5": (b"qfcommit", commitment, 12),
            "shares of a session": (b"qbp384sigs", ser_compact_size(1) + bytes([1]) + ser_compact_size(MEMBERS) +
                                    b''.join(i.to_bytes(2, 'little') + EVAL for i in range(MEMBERS)), 20),
            "shares": (b"qsigshare", ser_compact_size(32) + share * 32, 20),
            "session of a P-384 quorum": (b"qsigsesann", bytes([1, LLMQ_P384_CHAINLOCKS]) + quorum_hash + request_id + msg_hash, 20),
            "share inventory": (b"qsigsinv", bytes([1]) + bitset(MEMBERS), 20),
            "share request": (b"qgetsigs", bytes([1]) + bitset(MEMBERS), 20),
            "DKG contribution": (b"qcontrib", dkg_head + vector + bytes(96) + ser_compact_size(MEMBERS) + (POINT + bytes(64)) * MEMBERS, 12),
            "DKG complaint": (b"qcomplaint", dkg_head + bitset(MEMBERS) + bitset(MEMBERS) + bytes(96), 20),
            "DKG justification": (b"qjustify", dkg_head + ser_compact_size(MEMBERS) + (bytes(4) + bytes(48)) * MEMBERS + bytes(96), 20),
            "DKG premature commitment": (b"qpcommit", dkg_head + bitset(MEMBERS) + POINT + h(7) + EVAL + bytes(96), 20),
            "quorum data request": (b"qgetdata", bytes([LLMQ_P384_CHAINLOCKS]) + quorum_hash + (3).to_bytes(2, 'little') + protx_hash, 20),
            "quorum data": (b"qdata", bytes([LLMQ_P384_CHAINLOCKS]) + quorum_hash + (3).to_bytes(2, 'little') + protx_hash + bytes([0]) + vector, 20),
            "masternode authentication": (b"mnauthp384", protx_hash + bytes(96), 20),
        }
        # The transactions whose payloads have a P-384 form, with as much of it as a payload holds
        # (of the larger limit, where the type has one)
        signers = 400
        ehf = bytes([2, 16]) + tip + certificate(signers)
        unlock = (bytes([3]) + (7).to_bytes(8, 'little') + (1000).to_bytes(4, 'little') + (5).to_bytes(4, 'little') + tip +
                  bytes([1]) + ser_compact_size(len(certificate(signers))) + certificate(signers))
        qc_payload = (1).to_bytes(2, 'little') + (5).to_bytes(4, 'little') + commitment
        keys = (1).to_bytes(2, 'little') + protx_hash + POINT + h(8) + bytes(96) + bytes(96)
        txs = {
            "transaction: EHF signal version 2": self.bare(7, ehf),
            "transaction: asset unlock version 3": self.bare(9, unlock, [CTxOut(COIN + attempt, b'\x51')]),
            "transaction: commitment version 5": self.bare(6, qc_payload, [CTxOut(attempt, b'\x51')] if attempt else None),
            "transaction: P-384 key (type 18)": self.bare(18, keys, [CTxOut(COIN + attempt, b'\x51')]),
        }
        if attempt:
            txs["transaction: EHF signal version 2"] = self.bare(7, ehf, [CTxOut(attempt, b'\x51')])
        for name, tx_hex in txs.items():
            payloads[name] = (b"tx", bytes.fromhex(tx_hex), 20)
        return payloads, txs

    def heavy_blocks(self, txs, attempt):
        """Blocks on the tip with each of those transactions, and with a coinbase of version 5 that
        carries a certificate."""
        cbtx = self.template.vtx[0].vExtraPayload
        blocks = {}
        coinbase_v5 = (5).to_bytes(2, 'little') + cbtx[2:] + ser_uint256(0) + ser_compact_size(0) + bytes(49) + certificate()
        for name, (tx_hex, coinbase_payload) in ({name.replace("transaction", "block"): (tx_hex, None) for name, tx_hex in txs.items()} |
                                                 {"block: coinbase version 5 with a certificate": (None, coinbase_v5)}).items():
            block = copy.deepcopy(self.template)
            if tx_hex is not None:
                tx = CTransaction()
                tx.deserialize(BytesIO(bytes.fromhex(tx_hex)))
                tx.rehash()
                block.vtx.append(tx)
            if coinbase_payload is not None:
                block.vtx[0].vExtraPayload = coinbase_payload
                block.vtx[0].rehash()
            block.nTime += attempt
            block.hashMerkleRoot = block.calc_merkle_root()
            block.solve()
            blocks[name] = block
        return blocks

    def observe(self, node, blocksonly=None):
        """What `node` does with everything the sweep offers. The blocks-only passes go to
        `blocksonly`, or to `node` itself started again as a node that relays no transactions."""
        junk = bytes(8)
        seen = {}
        costs = {}
        index = self.nodes.index(node)

        def second_node():
            if blocksonly is not None:
                self.restart_node(self.nodes.index(blocksonly), extra_args=self.extra_args[self.nodes.index(blocksonly)] + ["-blocksonly"])
                return blocksonly
            self.restart_node(index, extra_args=self.extra_args[index] + ["-blocksonly"])
            return node

        messages = sorted(set(re.findall(r'inline constexpr const char\* \w+\{"(\w+)"\};', self.source('src', 'protocol.h'))))
        assert len(messages) > 60 and "qbp384sigs" in messages and "version" in messages
        inv_types = sorted({int(n) for n in re.findall(r'\bMSG_\w+\s*=\s*(\d+),', self.source('src', 'protocol.h'))})
        assert len(inv_types) > 20 and 120 in inv_types

        def messages_and_inventory(kind, target):
            for name in messages + [UNKNOWN_MESSAGE]:
                _, answer = self.probe(target, lambda peer: peer.send_message(msg_generic(name.encode(), junk)), name)
                seen.setdefault("messages", {}).setdefault(name, {})[kind] = answer
                target.disconnect_p2ps()
            for inv_type in inv_types + [UNKNOWN_TYPE]:
                item = CInv(inv_type, int.from_bytes(hashlib.sha256(b"p384 dormant %d" % inv_type).digest(), 'little'))
                answers = {}
                for message_name, message in (("inv", msg_inv([item])), ("getdata", msg_getdata([item]))):
                    peer, answer = self.probe(target, lambda peer: peer.send_message(message))
                    # whether the node asked for what was announced, and whether it said it does not have what was asked for
                    answer["asked"] = any(i.hash == item.hash for i in getattr(peer.last_message.get("getdata"), "inv", []))
                    answer["notfound"] = "notfound" in peer.last_message
                    answers[message_name] = answer
                    target.disconnect_p2ps()
                seen.setdefault("inventory", {}).setdefault(str(inv_type), {})[kind] = answers

        messages_and_inventory("relay", node)

        def burst(message_name, payload, count):
            def send(peer):
                try:
                    for _ in range(count):
                        peer.send_message(msg_generic(message_name, payload))
                except IOError:
                    # disconnected for what it sent so far
                    pass
            return send

        attempts = [self.heavy(attempt) for attempt in range(3)]
        seen["heavy"] = {}
        for name, (message_name, _, _) in attempts[0][0].items():
            seen["heavy"][name], costs[name] = self.cheapest(node, [burst(*payloads[name]) for payloads, _ in attempts], message_name.decode())
        blocks = [self.heavy_blocks(txs, attempt) for attempt, (_, txs) in enumerate(attempts)]
        tip = node.getbestblockhash()
        for name in blocks[0]:
            sends = [burst(b"block", of_attempt[name].serialize(), 1) for of_attempt in blocks]
            answer, costs[name] = self.cheapest(node, sends, "block")
            assert_equal(node.getbestblockhash(), tip)
            status = [t['status'] for t in node.getchaintips() if t['hash'] == blocks[0][name].hash]
            answer["block"] = status[0] if status else "absent"
            seen["heavy"][name] = answer

        tx_types = sorted({int(n) for n in re.findall(r'\bTRANSACTION_\w+\s*=\s*(\d+),', self.source('src', 'primitives', 'transaction.h'))})
        assert len(tx_types) > 10 and 18 in tx_types
        limits = sorted({int(n) for n in re.findall(r'\bMAX_TX_EXTRA_PAYLOAD\w*\s*=\s*(\d+);', self.source('src', 'consensus', 'consensus.h'))})
        assert_equal(limits[0], 10000)
        assert len(limits) >= 2
        sizes = sorted({1} | {limit + d for limit in limits for d in (-1, 0, 1)})
        utxo = self.coins[-1]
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
                tx_hex = self.nodes[0].signrawtransactionwithwallet(tx.serialize().hex())['hex']
                seen["transactions"][f"{tx_type}/{size}"] = {
                    "mempool": node.testmempoolaccept([tx_hex])[0].get('reject-reason', 'accepted'),
                    "block": self.block_answer(node, [tx_hex]),
                    "block after a transaction that is not final": self.block_answer(node, [not_final.serialize().hex(), tx_hex]),
                }

        messages_and_inventory("blocksonly", second_node())
        return seen, costs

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
        path = os.path.join(self.config["environment"]["SRCDIR"], 'test', 'functional', 'data', 'p384_dormant_reference.json')
        self.perf = shutil.which("perf") is not None and subprocess.run(
            ["perf", "stat", "-e", "instructions:u", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if not self.perf:
            self.log.warning("perf stat is not available: the answers are compared, the instructions are not counted")
        if WRITE_REFERENCE:
            self.log.info("Every message, inventory type and transaction type of the source tree, offered to the base")
            seen, costs = self.observe(self.nodes[0], self.nodes[1])
            seen["instructions"] = costs
            with open(path, 'w', encoding='utf8') as f:
                json.dump(seen, f, indent=1, sort_keys=True)
                f.write("\n")
            self.log.info(f"  reference written to {path}")
            return
        with open(path, encoding='utf8') as f:
            reference = json.load(f)
        base_costs = reference.pop("instructions")
        unknown = {"messages": UNKNOWN_MESSAGE, "inventory": str(UNKNOWN_TYPE)}
        targets = [("the base", self.nodes[0], self.nodes[1])] if DEVELOP else (
            [("cannot activate", self.nodes[0], self.nodes[2])] + [(state, self.nodes[index], None) for state, index in self.state_nodes.items()])
        differences = []
        for label, node, blocksonly in targets:
            self.log.info(f"Every message, inventory type and transaction type of the source tree gets the answer the base gives: {label}")
            seen, costs = self.observe(node, blocksonly)
            self.log.info(f"  offered: { {section: len(entries) for section, entries in seen.items()} }")
            for section, entries in seen.items():
                for key, answer in entries.items():
                    expected = reference[section].get(key)
                    if expected is None:
                        # the base does not know it: the answer it gives to what it does not know
                        stand_in = unknown.get(section) or f"{UNKNOWN_TYPE}/{key.split('/')[1]}"
                        expected = json.loads(json.dumps(reference[section][stand_in]).replace(f'"{UNKNOWN_MESSAGE}"', f'"{key}"'))
                    if answer != expected:
                        differences.append(f"{label}: {section} {key}: {json.dumps(answer, sort_keys=True)} where the base has {json.dumps(expected, sort_keys=True)}")
            for name, cost in costs.items():
                if cost is None or base_costs.get(name) is None:
                    continue
                bound = COST_FACTOR * base_costs[name] + COST_IDLE
                self.log.info(f"  {name}: {cost / 1e6:.1f} M instructions, the base {base_costs[name] / 1e6:.1f} M")
                if cost > bound:
                    differences.append(f"{label}: {name}: {cost} instructions, more than {COST_FACTOR} times the base's {base_costs[name]} and {COST_IDLE}")
        for difference in differences:
            self.log.error("  " + difference)
        assert not differences, f"{len(differences)} answers differ from the base's"


if __name__ == '__main__':
    P384DormantTest().main()
