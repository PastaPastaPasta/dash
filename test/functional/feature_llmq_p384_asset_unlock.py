#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Asset unlocks authorised by the P-384 Platform quorum type.

A version 3 asset unlock payload names the scheme of its proof. From the shadow
stage of the p384tvrf deployment a withdrawal may carry a P-384 certificate of
the P-384 Platform quorum; from the exclusive stage it has to.
"""

import copy
import struct
from decimal import Decimal

from test_framework.asset_locks import AssetLocksMixin, tiny_amount
from test_framework.messages import (
    COIN,
    CTransaction,
    CTxOut,
    hash256,
    msg_platformban,
    ser_compact_size,
    ser_string,
    ser_uint256,
)
from test_framework.p2p import P2PInterface
from test_framework.script_util import key_to_p2pk_script
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import generate_keypair

V24_HEIGHT = 200
ACTIVATION_HEIGHT = 250
DKG_DELAY = 8
SIGNING_DELAY = 16
EXCLUSIVE_DELAY = 110
EXCLUSIVE_HEIGHT = ACTIVATION_HEIGHT + EXCLUSIVE_DELAY
LLMQ_TEST_PLATFORM = 106
LLMQ_P384_PLATFORM = 122
SCHEME_BLS = 0
SCHEME_P384 = 1


class LLMQP384AssetUnlockTest(AssetLocksMixin, DashTestFramework):
    def set_test_params(self):
        self.set_asset_locks_test_params([
            f"-vbparams=v24:0:999999999999:{V24_HEIGHT}:10:8:6:5:0",
            f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0",
            f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:{EXCLUSIVE_DELAY}:1:0:0",
        ])
        self.p384_keys = True
        # keep the credit pool to what this test locks and unlocks
        self.mn_rr_height = 5000

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def unlock_tx(self, payload, withdrawal, pubkey):
        tx = CTransaction()
        tx.vin = []
        tx.vout = [CTxOut(withdrawal - tiny_amount, key_to_p2pk_script(pubkey))]
        tx.nVersion = 3
        tx.nType = 9
        tx.vExtraPayload = payload
        return tx

    def create_unlock_v3(self, index, pubkey, scheme, llmq_type, withdrawal=COIN, proof=None):
        """A version 3 asset unlock, signed by the quorum type of its scheme unless a proof is given."""
        request_id = self.create_assetunlock_request_id(index)
        quorum_hash = self.mninfo[0].get_node(self).quorum("selectquorum", llmq_type, request_id)["quorumHash"]
        prefix = bytes([3]) + struct.pack("<Q", index) + struct.pack("<I", tiny_amount)
        signing_info = struct.pack("<I", self.nodes[0].getblockcount()) + ser_uint256(int(quorum_hash, 16)) + bytes([scheme])
        if proof is None:
            # the quorum signs the transaction with an empty proof
            unsigned = self.unlock_tx(prefix + signing_info + ser_compact_size(0), withdrawal, pubkey)
            msg_hash = hash256(unsigned.serialize())[::-1].hex()
            proof = bytes.fromhex(self.get_recovered_sig(request_id, msg_hash, llmq_type=llmq_type)["sig"])
        tx = self.unlock_tx(prefix + signing_info + ser_compact_size(len(proof)) + proof, withdrawal, pubkey)
        # the txid covers the payload only up to the fee
        stable = copy.deepcopy(tx)
        stable.vExtraPayload = prefix
        return tx, hash256(stable.serialize())[::-1].hex()

    def accept(self, tx):
        return self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]

    def assert_rejected(self, tx, reason):
        result = self.accept(tx)
        assert not result['allowed']
        assert_equal(result['reject-reason'], reason)

    def mine_unlock(self, tx, txid):
        node = self.nodes[0]
        balance = self.get_credit_pool_balance()
        assert self.accept(tx)['allowed']
        assert_equal(node.sendrawtransaction(hexstring=tx.serialize().hex(), maxfeerate=0), txid)
        self.bump_mocktime(10 * 60 + 1)
        block_hash = self.generate(node, 1)[0]
        assert txid in node.getblock(block_hash)['tx']
        assert_equal(self.get_credit_pool_balance(), balance - COIN)
        return node.getrawtransaction(txid, 1)['assetUnlockTx']

    def get_credit_pool_balance(self):
        node = self.nodes[0]
        return int(COIN * node.getblock(node.getbestblockhash())['cbTx']['creditPoolBalance'])

    def run_test(self):
        node = self.nodes[0]
        self.set_sporks()
        for _ in range(2):
            self.dynamically_add_masternode(evo=True)
        privkey, pubkey = generate_keypair(wif=True)
        node.importprivkey(privkey)

        self.activate_by_name('v24', V24_HEIGHT)
        self.log.info("Before the deployment a version 3 payload is not a valid asset unlock")
        coin = node.listunspent(query_options={'minimumAmount': Decimal("50")}).pop()
        lock_tx = self.create_assetlock(coin, 20 * COIN, pubkey)
        node.sendrawtransaction(hexstring=lock_tx.serialize().hex(), maxfeerate=0)
        self.bump_mocktime(10 * 60 + 1)
        self.generate(node, 1)
        assert_equal(self.get_credit_pool_balance(), 20 * COIN)
        self.mine_quorum_2_nodes()
        early, _ = self.create_unlock_v3(301, pubkey, SCHEME_P384, LLMQ_TEST_PLATFORM, proof=b'\x00' * 100)
        # (the answer of a node without the deployment: the form is not known until the deployment is active)
        self.assert_rejected(early, 'bad-assetunlocktx-payload')

        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.log.info("The P-384 Platform quorum forms from the Evo nodes, next to the BLS one")
        self.mine_quorum(llmq_type_name='llmq_p384_platform', expected_members=2, expected_connections=1,
                         expected_contributions=2, expected_commitments=2, llmq_type=LLMQ_P384_PLATFORM)
        assert node.getblockcount() >= ACTIVATION_HEIGHT + SIGNING_DELAY
        assert node.getblockcount() < EXCLUSIVE_HEIGHT - 20

        self.log.info("'quorum platformsign' reaches the P-384 Platform quorums through its scheme argument")
        [p384_quorum] = node.quorum('list')['llmq_p384_platform']
        members = [m['proTxHash'] for m in node.quorum('info', LLMQ_P384_PLATFORM, p384_quorum)['members']]
        member = next(mn for mn in self.mninfo if mn.proTxHash in members).get_node(self)
        request_id, msg_hash = "%064x" % 0x122, "%064x" % 0x1220
        share = member.quorum("platformsign", request_id, msg_hash, p384_quorum, False, "p384tvrf")
        assert_equal(share['llmqType'], LLMQ_P384_PLATFORM)
        assert_equal(len(share['signature']) // 2, 113)
        assert_equal(member.quorum("platformsign", request_id, msg_hash, "", False)['llmqType'], LLMQ_TEST_PLATFORM)
        assert_equal(member.quorum("platformsign", request_id, msg_hash, "", False, "bls")['llmqType'], LLMQ_TEST_PLATFORM)
        assert_raises_rpc_error(-8, 'scheme must be', member.quorum, "platformsign", request_id, msg_hash, "", False, "p384")

        self.log.info("In the shadow stage a withdrawal is valid with a BLS signature or with a P-384 certificate")
        bls_v2 = self.create_assetunlock(302, COIN, pubkey, version=2)
        assert self.accept(bls_v2)['allowed']
        tx, txid = self.create_unlock_v3(303, pubkey, SCHEME_P384, LLMQ_P384_PLATFORM)
        payload = self.mine_unlock(tx, txid)
        assert_equal(payload['version'], 3)
        assert_equal(payload['scheme'], SCHEME_P384)
        assert_equal(len(payload['proof']) // 2, 1 + 1 + 2 * 113)
        assert 'quorumSig' not in payload
        tx, txid = self.create_unlock_v3(304, pubkey, SCHEME_BLS, LLMQ_TEST_PLATFORM)
        assert_equal(self.mine_unlock(tx, txid)['scheme'], SCHEME_BLS)

        self.log.info("A proof that does not fit its scheme or its transaction is refused")
        tx, _ = self.create_unlock_v3(305, pubkey, SCHEME_P384, LLMQ_P384_PLATFORM)
        good_payload = tx.vExtraPayload
        tampered = copy.deepcopy(tx)
        tampered.vExtraPayload = good_payload[:-1] + bytes([good_payload[-1] ^ 1])
        self.assert_rejected(tampered, 'bad-assetunlock-not-verified')
        other_output = copy.deepcopy(tx)
        other_output.vout[0].nValue -= 1
        self.assert_rejected(other_output, 'bad-assetunlock-not-verified')
        unknown_scheme, _ = self.create_unlock_v3(305, pubkey, 2, LLMQ_P384_PLATFORM, proof=good_payload[51:])
        self.assert_rejected(unknown_scheme, 'bad-assetunlock-proof')
        wrong_scheme, _ = self.create_unlock_v3(305, pubkey, SCHEME_BLS, LLMQ_P384_PLATFORM, proof=good_payload[51:])
        self.assert_rejected(wrong_scheme, 'bad-assetunlock-proof')
        trailing = copy.deepcopy(tx)
        trailing.vExtraPayload = good_payload + b'\x00'
        self.assert_rejected(trailing, 'bad-assetunlocktx-payload')
        assert self.accept(tx)['allowed']

        self.log.info("In the exclusive stage only the P-384 certificate is valid")
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        # The BLS quorum signs while it still exists: from the exclusive stage the BLS types are retired
        self.generate(node, EXCLUSIVE_HEIGHT - 2 - node.getblockcount())
        bls_v2 = self.create_assetunlock(306, COIN, pubkey, version=2)
        bls_v3, _ = self.create_unlock_v3(306, pubkey, SCHEME_BLS, LLMQ_TEST_PLATFORM)
        assert self.accept(bls_v2)['allowed'] and self.accept(bls_v3)['allowed']
        assert 'llmq_test_platform' in node.quorum('list')
        # one more, which is in the mempool when the switch comes
        pending, pending_txid = self.create_unlock_v3(390, pubkey, SCHEME_BLS, LLMQ_TEST_PLATFORM)
        assert_equal(node.sendrawtransaction(hexstring=pending.serialize().hex(), maxfeerate=0), pending_txid)
        self.sync_mempools()
        # ... and two Platform bans, of two evonodes: one is delivered now, one after the switch
        bans = [self.sign_platform_ban(mn) for mn in self.mninfo[:2]]
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log([f"PLATFORMBAN -- hash: {bans[0][1]} forward message to other nodes"]):
            peer.send_and_ping(bans[0][0])
        self.bump_mocktime(1)
        self.generateblock(node, node.getnewaddress(), [])
        self.assert_rejected(bls_v2, 'bad-assetunlock-bls-exclusive')
        self.assert_rejected(bls_v3, 'bad-assetunlock-bls-exclusive')
        # The withdrawal that waited is not valid in the next block, and is gone from every
        # mempool, with any lock it had; the same withdrawal with the P-384 quorum's certificate
        # (the same transaction id: the id does not cover the proof) is taken and mined
        for n in self.nodes:
            assert pending_txid not in n.getrawmempool()
            assert_equal(n.getislocks([pending_txid]), ["None"])
        again, again_txid = self.create_unlock_v3(390, pubkey, SCHEME_P384, LLMQ_P384_PLATFORM)
        assert_equal(again_txid, pending_txid)
        assert_equal(self.mine_unlock(again, again_txid)['scheme'], SCHEME_P384)
        self.log.info("A Platform ban, signed by a BLS quorum, is refused in the exclusive stage")
        with node.assert_debug_log([f"PLATFORMBAN -- hash: {bans[1][1]} protx_hash: {self.mninfo[1].proTxHash} refused: BLS quorums are retired"],
                                   unexpected_msgs=[f"PLATFORMBAN -- hash: {bans[1][1]} forward message to other nodes"]):
            peer.send_and_ping(bans[1][0])
        quorum_types = node.quorum('list')
        assert 'llmq_test_platform' not in quorum_types and 'llmq_test' not in quorum_types
        assert 'llmq_p384_platform' in quorum_types
        tx, txid = self.create_unlock_v3(306, pubkey, SCHEME_P384, LLMQ_P384_PLATFORM)
        assert_equal(self.mine_unlock(tx, txid)['scheme'], SCHEME_P384)
        self.sync_all()


    def sign_platform_ban(self, mn):
        """A Platform ban of `mn` at the current height, signed by the BLS Platform quorum, and its hash."""
        node = self.nodes[0]
        msg = msg_platformban()
        msg.protx_hash = int(mn.proTxHash, 16)
        msg.requested_height = node.getblockcount()
        request_id = hash256(ser_string(b"PlatformPoSeBan") + ser_uint256(msg.protx_hash) +
                             msg.requested_height.to_bytes(4, "little"))[::-1].hex()
        msg.quorum_hash = int(self.mninfo[0].get_node(self).quorum("selectquorum", LLMQ_TEST_PLATFORM, request_id)["quorumHash"], 16)
        recsig = self.get_recovered_sig(request_id, format(msg.calc_sha256(), '064x'), llmq_type=LLMQ_TEST_PLATFORM,
                                        use_platformsign=True)
        msg.sig = bytes.fromhex(recsig["sig"])
        return msg, hash256(msg.serialize()[:-96])[::-1].hex()


if __name__ == '__main__':
    LLMQP384AssetUnlockTest().main()
