#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a peer can and cannot do with the messages of the p384tvrf deployment.

The test holds the secret shares of a P-384 quorum (the members hand them out over RPC),
so it can make valid and invalid partial evaluations and certificates itself and send
them as a peer would: ChainLocks, recovered signatures and batches of shares.
"""

import random
import signal
import struct
import subprocess
import time

from test_framework.messages import (
    CInv,
    MSG_P384_CLSIG,
    hash256,
    msg_generic,
    msg_inv,
    msg_p384clsig,
    ser_compact_size,
    ser_string,
    ser_uint256,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import DashTestFramework
from test_framework.util import assert_equal
from test_framework import p384, tvrf

ACTIVATION_HEIGHT = 300
DKG_DELAY = 20
SIGNING_DELAY = 68
SHADOW_HEIGHT = ACTIVATION_HEIGHT + SIGNING_DELAY
LLMQ_TEST = 100
LLMQ_P384_CHAINLOCKS = 120
MSG_QUORUM_FINAL_COMMITMENT = 21


class LLMQP384P2PTest(DashTestFramework):
    def set_test_params(self):
        # node 0 mines, node 1 is a plain node that the test peers talk to, nodes 2-6 are masternodes
        self.set_dash_test_params(7, 5)
        self.set_dash_llmq_test_params(5, 3)
        self.p384_keys = True
        for args in self.extra_args:
            args.append(f"-vbparams=p384tvrf:0:999999999999:{ACTIVATION_HEIGHT}:10:8:6:5:0")
            args.append(f"-p384tvrfdelays={DKG_DELAY}:{SIGNING_DELAY}:-1")
            # The test's peers prove the key of a masternode that is running. A member that asks
            # the others for its key share connects to them, and that connection takes the place
            # of the one the test's peer has under the same key
            args.append("-llmq-data-recovery=0")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        self.add_wallet_options(parser)

    def run_test(self):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        self.activate_by_name('p384tvrf', ACTIVATION_HEIGHT)
        self.register_p384_keys()
        self.generate(node, ACTIVATION_HEIGHT + DKG_DELAY - node.getblockcount())
        self.mine_until_mns_confirmed_for_next_dkg()
        self.quorum_hash = self.mine_quorum(llmq_type_name="llmq_p384_chainlocks", llmq_type=LLMQ_P384_CHAINLOCKS)

        # the secret share of every member, by its index in the quorum
        self.shares = {}
        self.member_nodes = {}
        for mn in self.mninfo:
            info = mn.get_node(self).quorum('info', LLMQ_P384_CHAINLOCKS, self.quorum_hash, True)
            index = [m['proTxHash'] for m in info['members']].index(mn.proTxHash)
            self.shares[index] = int(info['secretKeyShare'], 16)
            self.member_nodes[index] = mn.get_node(self)
        assert_equal(sorted(self.shares), list(range(self.llmq_size)))
        self.commitment = self.commitment_id(node, self.quorum_hash)

        self.test_shares_from_a_peer()
        self.test_recovered_sigs_from_a_peer()
        self.test_chainlocks_from_a_peer()
        self.test_what_a_stranger_can_make_a_node_spend()
        self.test_what_a_member_can_make_a_node_spend()
        self.test_shares_across_a_replaced_commitment()

    # ---- helpers ----

    def sign_hash(self, request_id, msg_hash, llmq_type=LLMQ_P384_CHAINLOCKS):
        return hash256(bytes([llmq_type]) + ser_uint256(int(self.quorum_hash, 16)) + request_id + msg_hash)

    def partial(self, index, sign_hash):
        return tvrf.evaluate(self.shares[index], sign_hash, random.randrange(1, p384.N))

    def certificate(self, sign_hash, signers):
        return tvrf.ser_certificate(self.llmq_size, {index: self.partial(index, sign_hash) for index in signers})

    def recovered_sig(self, request_id, msg_hash, cert, quorum_hash=None):
        quorum_hash = int(self.quorum_hash, 16) if quorum_hash is None else quorum_hash
        return msg_generic(b"qsigrec", bytes([LLMQ_P384_CHAINLOCKS]) + ser_uint256(quorum_hash) + request_id + msg_hash + cert)

    def commitment_id(self, node, quorum_hash):
        """What a member's shares say they are for: the hash of the verification vector of the
        commitment that the chain has for the quorum."""
        mined_in = node.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)['minedBlock']
        [commitment] = [tx['qcTx']['commitment'] for tx in node.getblock(mined_in, 2)['tx']
                        if tx['type'] == 6 and tx['qcTx']['commitment']['llmqType'] == LLMQ_P384_CHAINLOCKS and
                        tx['qcTx']['commitment']['quorumHash'] == quorum_hash]
        return ser_uint256(int(commitment['quorumVvecHash'], 16))

    def session(self, session_id, request_id, msg_hash, commitment=None):
        """Announces a signing session, as a member does before it sends shares for it."""
        return msg_generic(b"qp384sesann", ser_compact_size(1) + bytes([session_id, LLMQ_P384_CHAINLOCKS]) +
                           ser_uint256(int(self.quorum_hash, 16)) + request_id + msg_hash +
                           (self.commitment if commitment is None else commitment))

    def share_batch(self, session_id, shares, msgtype=b"qbp384sigs"):
        data = ser_compact_size(1) + bytes([session_id]) + ser_compact_size(len(shares))
        for index, share in shares:
            data += struct.pack("<H", index) + share
        return msg_generic(msgtype, data)

    def has_recsig(self, node, request_id, msg_hash):
        return node.quorum("hasrecsig", LLMQ_P384_CHAINLOCKS, request_id[::-1].hex(), msg_hash[::-1].hex())

    def new_request(self):
        return random.randbytes(32), random.randbytes(32)

    def mine_without_dkg(self, count):
        node = self.nodes[0]
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()
        for _ in range(count):
            self.bump_mocktime(1)
            self.generate(node, 1)

    def member_peer(self, node, protx_hash=None):
        """A peer that `node` takes for a masternode: for a member of the quorum other than itself,
        unless another `protx_hash` is given. (A masternode proves its key with a signature; the
        test says so over RPC, as regtest allows.)"""
        known = {p['id'] for p in node.getpeerinfo()}
        peer = node.add_p2p_connection(P2PInterface())
        [peer_id] = {p['id'] for p in node.getpeerinfo()} - known
        member = next(mn for mn in self.mninfo if mn.get_node(self) is not node)
        assert node.mnauth(peer_id, protx_hash or member.proTxHash, member.pubKeyOperator)
        return peer

    def wait_for_log_since(self, node, offset, patterns, timeout=20):
        """Waits until the node has logged one of `patterns` (bytes) after `offset`, and returns the one that came first."""
        found = []

        def logged():
            with open(node.debug_log_path, "rb") as log:
                log.seek(offset)
                text = log.read()
            hits = [(text.find(p), p) for p in patterns if p in text]
            if hits:
                found.append(min(hits)[1])
            return bool(hits)
        self.wait_until(logged, timeout=timeout)
        return found[-1]

    def drop_peer(self, node, peer):
        """Disconnects one of the test's peers and waits until the node has let go of it."""
        count = len(node.getpeerinfo())
        peer.peer_disconnect()
        peer.wait_for_disconnect()
        self.wait_until(lambda: len(node.getpeerinfo()) < count)

    def expect_ban(self, node, message, log, setup=None, member=False):
        """A fresh peer sends `message` (after the `setup` messages) and is disconnected for it."""
        peer = self.member_peer(node) if member else node.add_p2p_connection(P2PInterface())
        for msg in setup or []:
            peer.send_message(msg)
        peer.sync_with_ping()
        with node.assert_debug_log([log], timeout=20):
            peer.send_message(message)
        peer.wait_for_disconnect()

    # ---- shares ----

    def test_shares_from_a_peer(self):
        self.log.info("A member takes valid shares from a peer and recovers the certificate from them")
        receiver_index = 0
        receiver = self.member_nodes[receiver_index]
        others = [index for index in sorted(self.shares) if index != receiver_index]

        request_id, msg_hash = self.new_request()
        sign_hash = self.sign_hash(request_id, msg_hash)
        enough = self.share_batch(1, [(index, self.partial(index, sign_hash)) for index in others[:self.llmq_threshold]])

        self.log.info("Shares are taken from the members of the quorum, over connections on which they proved a masternode key")
        stranger = receiver.add_p2p_connection(P2PInterface())
        stranger.send_message(self.session(1, request_id, msg_hash))
        with receiver.assert_debug_log(["P-384 shares from a peer that is no masternode"]):
            stranger.send_message(enough)
            stranger.sync_with_ping()
        assert stranger.is_connected
        assert not self.has_recsig(receiver, request_id, msg_hash)
        # ten times, and the peer is gone
        for _ in range(9):
            stranger.send_message(enough)
        stranger.wait_for_disconnect()
        # a masternode that is no member of the quorum
        outsider = self.member_peer(receiver, protx_hash=random.randbytes(32).hex())
        outsider.send_message(self.session(1, request_id, msg_hash))
        with receiver.assert_debug_log(["P-384 shares from a masternode that is no member of the quorum"]):
            outsider.send_message(enough)
            outsider.wait_for_disconnect()
        assert not self.has_recsig(receiver, request_id, msg_hash)

        peer = self.member_peer(receiver)
        peer.send_message(self.session(1, request_id, msg_hash))
        # one share short of the threshold: nothing is recovered
        peer.send_message(self.share_batch(1, [(index, self.partial(index, sign_hash)) for index in others[:self.llmq_threshold - 1]]))
        peer.sync_with_ping()
        self.bump_mocktime(2)
        assert not self.wait_until(lambda: self.has_recsig(receiver, request_id, msg_hash), timeout=3, do_assert=False)
        peer.send_message(self.share_batch(1, [(others[self.llmq_threshold - 1], self.partial(others[self.llmq_threshold - 1], sign_hash))]))
        self.wait_until(lambda: self.has_recsig(receiver, request_id, msg_hash), timeout=20)
        recsig = receiver.quorum("getrecsig", LLMQ_P384_CHAINLOCKS, request_id[::-1].hex(), msg_hash[::-1].hex())
        _, evals = tvrf.parse_certificate(bytes.fromhex(recsig['sig']))
        assert_equal(sorted(evals), others[:self.llmq_threshold])
        # the same shares again are not an offence
        peer.send_message(self.share_batch(1, [(others[0], self.partial(others[0], sign_hash))]))
        peer.sync_with_ping()
        assert peer.is_connected
        receiver.disconnect_p2ps()

        self.log.info("A share that does not verify gets the peer banned, and nothing is recovered from its batch")
        request_id, msg_hash = self.new_request()
        sign_hash = self.sign_hash(request_id, msg_hash)
        good = [(index, self.partial(index, sign_hash)) for index in others[:self.llmq_threshold]]
        # a valid proof of another member's share
        swapped = good[:-1] + [(good[-1][0], self.partial(good[0][0], sign_hash))]
        self.expect_ban(receiver, self.share_batch(2, swapped), "invalid sig shares from other node, banning",
                        setup=[self.session(2, request_id, msg_hash)], member=True)
        # a valid share for another message
        other_hash = self.sign_hash(request_id, random.randbytes(32))
        replayed = good[:-1] + [(good[-1][0], self.partial(good[-1][0], other_hash))]
        self.expect_ban(receiver, self.share_batch(2, replayed), "invalid sig shares from other node, banning",
                        setup=[self.session(2, request_id, msg_hash)], member=True)
        # a point that is not on the curve: a share is read as bytes, and decoded when it is verified
        off_curve = good[:-1] + [(good[-1][0], b'\x02' + b'\xff' * 48 + good[-1][1][49:])]
        self.expect_ban(receiver, self.share_batch(2, off_curve), "invalid sig shares from other node, banning",
                        setup=[self.session(2, request_id, msg_hash)], member=True)
        assert not self.has_recsig(receiver, request_id, msg_hash)

        self.log.info("Malformed batches get the peer banned before any share is checked")
        setup = [self.session(3, request_id, msg_hash)]
        self.expect_ban(receiver, self.share_batch(3, [good[0], good[0]]), "Misbehaving", setup=setup, member=True)
        self.expect_ban(receiver, self.share_batch(3, [(self.llmq_size, good[0][1])]), "quorumMember out of bounds", setup=setup, member=True)
        # BLS shares for a P-384 session, and a truncated share
        self.expect_ban(receiver, self.share_batch(3, [(good[0][0], b'\x00' * 96)], msgtype=b"qbsigs"),
                        "shares of the wrong scheme", setup=setup, member=True)
        self.expect_ban(receiver, self.share_batch(3, [(good[0][0], good[0][1][:-1])]), "Misbehaving", setup=setup, member=True)
        assert not self.has_recsig(receiver, request_id, msg_hash)

    # ---- recovered signatures ----

    def test_recovered_sigs_from_a_peer(self):
        target = self.nodes[1]
        signers = list(range(self.llmq_threshold))

        self.log.info("A node takes a valid certificate from a peer as a recovered signature")
        request_id, msg_hash = self.new_request()
        sign_hash = self.sign_hash(request_id, msg_hash)
        cert = self.certificate(sign_hash, signers)
        peer = target.add_p2p_connection(P2PInterface())
        peer.send_message(self.recovered_sig(request_id, msg_hash, cert))
        self.wait_until(lambda: self.has_recsig(target, request_id, msg_hash), timeout=20)

        self.log.info("Another valid certificate for the same request is the same recovered signature: ignored, no penalty")
        variant = self.certificate(sign_hash, signers[1:] + [self.llmq_size - 1])
        assert variant != cert
        assert_equal(tvrf.combine(variant), tvrf.combine(cert))
        peer.send_message(self.recovered_sig(request_id, msg_hash, variant))
        peer.send_message(self.recovered_sig(request_id, msg_hash, cert))
        peer.sync_with_ping()
        assert peer.is_connected
        stored = target.quorum("getrecsig", LLMQ_P384_CHAINLOCKS, request_id[::-1].hex(), msg_hash[::-1].hex())
        assert_equal(stored['sig'], cert.hex())

        self.log.info("Many valid certificates for one request in one burst are verified once")
        request_id, msg_hash = self.new_request()
        sign_hash = self.sign_hash(request_id, msg_hash)
        variants = [self.certificate(sign_hash, signers) for _ in range(6)]
        assert_equal(len(set(variants)), 6)
        several = [f"verified recovered sig(s). count={count}," for count in range(2, 7)]
        with target.assert_debug_log(["verified recovered sig(s). count=1,"], unexpected_msgs=several, timeout=20):
            for variant in variants:
                peer.send_message(self.recovered_sig(request_id, msg_hash, variant))
            self.wait_until(lambda: self.has_recsig(target, request_id, msg_hash), timeout=20)
            peer.sync_with_ping()
            self.bump_mocktime(1)
        assert peer.is_connected

        self.log.info("A recovered signature of a quorum the node does not know is dropped")
        request_id, msg_hash = self.new_request()
        unknown = self.recovered_sig(request_id, msg_hash, self.certificate(self.sign_hash(request_id, msg_hash), signers),
                                     quorum_hash=int(self.nodes[0].getblockhash(1), 16))
        peer.send_message(unknown)
        peer.sync_with_ping()
        self.bump_mocktime(2)
        assert not self.wait_until(lambda: self.has_recsig(target, request_id, msg_hash), timeout=3, do_assert=False)
        target.disconnect_p2ps()

        self.log.info("A certificate that does not verify gets the peer banned")
        log = "invalid recSig from other node, banning"
        sign_hash = self.sign_hash(request_id, msg_hash)
        good = self.certificate(sign_hash, signers)
        # one bit of the last response changed
        self.expect_ban(target, self.recovered_sig(request_id, msg_hash, good[:-1] + bytes([good[-1] ^ 1])), log)
        # a certificate for another message
        self.expect_ban(target, self.recovered_sig(request_id, msg_hash, self.certificate(self.sign_hash(request_id, request_id), signers)), log)
        # a certificate for the same request under the BLS quorum type of the same quorum hash
        self.expect_ban(target, self.recovered_sig(request_id, msg_hash, self.certificate(
            self.sign_hash(request_id, msg_hash, llmq_type=LLMQ_TEST), signers)), log)
        # one signer short of the threshold, and one more than the threshold: refused when read
        layout = "not the layout of a certificate of its quorum type"
        self.expect_ban(target, self.recovered_sig(request_id, msg_hash, self.certificate(sign_hash, signers[:-1])), layout)
        self.expect_ban(target, self.recovered_sig(request_id, msg_hash, self.certificate(sign_hash, signers + [self.llmq_size - 1])), layout)
        assert not self.has_recsig(target, request_id, msg_hash)

        self.log.info("A valid certificate is kept when the same peer sends an invalid one right after it")
        kept_id, kept_hash = self.new_request()
        bad_id, bad_hash = self.new_request()
        kept = self.recovered_sig(kept_id, kept_hash, self.certificate(self.sign_hash(kept_id, kept_hash), signers))
        bad_cert = self.certificate(self.sign_hash(bad_id, bad_hash), signers)
        bad = self.recovered_sig(bad_id, bad_hash, bad_cert[:-1] + bytes([bad_cert[-1] ^ 1]))
        peer = target.add_p2p_connection(P2PInterface())
        with target.assert_debug_log([log], timeout=20):
            peer.send_message(kept)
            peer.send_message(bad)
        peer.wait_for_disconnect()
        self.wait_until(lambda: self.has_recsig(target, kept_id, kept_hash), timeout=20)
        assert not self.has_recsig(target, bad_id, bad_hash)

        self.log.info("A certificate that is not an encoding of one is refused without work")
        peer = target.add_p2p_connection(P2PInterface())
        # a signer set of another size, and a signer index repeated
        for bad in (tvrf.ser_certificate(self.llmq_size + 1, {i: self.partial(i, sign_hash) for i in signers}),
                    good + good[-tvrf.PARTIAL_EVAL_SIZE:], good[:-1], b''):
            peer.send_message(self.recovered_sig(request_id, msg_hash, bad))
        target.disconnect_p2ps()
        assert not self.has_recsig(target, request_id, msg_hash)
        # the good one is still accepted afterwards
        peer = target.add_p2p_connection(P2PInterface())
        peer.send_message(self.recovered_sig(request_id, msg_hash, good))
        self.wait_until(lambda: self.has_recsig(target, request_id, msg_hash), timeout=20)
        target.disconnect_p2ps()

    # ---- ChainLocks ----

    def chainlock_hash(self, height, block_hash):
        return int.from_bytes(hash256(ser_string(b"p384-clsig") + struct.pack("<i", height) + ser_uint256(block_hash)), 'little')

    def chainlock_sign_hash(self, height, block_hash, llmq_type=LLMQ_P384_CHAINLOCKS):
        request_id = hash256(ser_string(b"clsig") + struct.pack("<i", height))
        return self.sign_hash(request_id, ser_uint256(block_hash), llmq_type=llmq_type)

    def p384_chainlock_height(self, node):
        return node.getbestchainlock().get('p384', {}).get('height', -1)

    def offer_chainlock(self, peer, height, block_hash, cert, expect_request=True):
        """Announces a P-384 ChainLock and sends it when the node asks for it."""
        clhash = self.chainlock_hash(height, block_hash)
        peer.last_message.pop("getdata", None)
        peer.send_message(msg_inv([CInv(MSG_P384_CLSIG, clhash)]))
        if not expect_request:
            peer.sync_with_ping()
            assert "getdata" not in peer.last_message
            return
        peer.wait_for_getdata([clhash])
        peer.send_message(msg_p384clsig(height, block_hash, cert))
        peer.sync_with_ping()

    def test_chainlocks_from_a_peer(self):
        node = self.nodes[0]
        target = self.nodes[1]
        signers = list(range(self.llmq_threshold))

        self.log.info("Before the shadow stage a P-384 ChainLock is not taken, however valid")
        self.mine_without_dkg(SHADOW_HEIGHT - 3 - node.getblockcount())
        self.sync_blocks()
        height = node.getblockcount()
        block_hash = int(node.getbestblockhash(), 16)
        early = self.certificate(self.chainlock_sign_hash(height, block_hash), signers)
        peer = target.add_p2p_connection(P2PInterface())
        self.offer_chainlock(peer, height, block_hash, early)
        assert_equal(self.p384_chainlock_height(target), -1)
        assert peer.is_connected
        target.disconnect_p2ps()

        self.log.info("In the shadow stage: the target has a block but not its P-384 ChainLock")
        self.mine_without_dkg(SHADOW_HEIGHT + 1 - node.getblockcount())
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip)
        self.wait_until(lambda: all(self.p384_chainlock_height(n) == node.getblockcount() for n in self.nodes), timeout=30)
        self.isolate_node(1)
        target.setnetworkactive(True)
        self.bump_mocktime(1)
        tip = self.generate(node, 1, sync_fun=self.no_op)[0]
        height = node.getblockcount()
        self.wait_until(lambda: self.p384_chainlock_height(node) == height, timeout=30)
        target.submitblock(node.getblock(tip, 0))
        assert_equal(target.getbestblockhash(), tip)
        assert_equal(self.p384_chainlock_height(target), height - 1)
        block_hash = int(tip, 16)
        sign_hash = self.chainlock_sign_hash(height, block_hash)
        good = self.certificate(sign_hash, signers)
        peer = target.add_p2p_connection(P2PInterface())

        self.log.info("A P-384 ChainLock that was not asked for costs the sender, and is not looked at")
        with target.assert_debug_log(["unrequested clsig"]):
            peer.send_message(msg_p384clsig(height, block_hash, good))
            peer.sync_with_ping()
        assert_equal(self.p384_chainlock_height(target), height - 1)

        self.log.info("Certificates that do not verify cost the sender and do not hide the valid ChainLock")
        bad_certs = [
            # signed for the next height, for another block, and under the BLS quorum type
            self.certificate(self.chainlock_sign_hash(height + 1, block_hash), signers),
            self.certificate(self.chainlock_sign_hash(height, block_hash ^ 1), signers),
            self.certificate(self.chainlock_sign_hash(height, block_hash, llmq_type=LLMQ_TEST), signers),
            self.certificate(sign_hash, signers[:-1]),
        ]
        for bad in bad_certs:
            with target.assert_debug_log(["invalid CLSIG"]):
                self.offer_chainlock(peer, height, block_hash, bad)
            assert_equal(self.p384_chainlock_height(target), height - 1)
        assert peer.is_connected

        self.log.info("Evaluations of members and one that is none: made to cost a verification, and the sender is gone at once")
        crafter = target.add_p2p_connection(P2PInterface())
        with target.assert_debug_log(["crafted P-384 ChainLock"]):
            clhash = self.chainlock_hash(height, block_hash)
            crafter.send_message(msg_inv([CInv(MSG_P384_CLSIG, clhash)]))
            crafter.wait_for_getdata([clhash])
            crafter.send_message(msg_p384clsig(height, block_hash, good[:-1] + bytes([good[-1] ^ 1])))
            crafter.wait_for_disconnect()
        assert_equal(self.p384_chainlock_height(target), height - 1)

        self.log.info("The valid ChainLock is taken from the same peer afterwards")
        self.offer_chainlock(peer, height, block_hash, good)
        self.wait_until(lambda: self.p384_chainlock_height(target) == height, timeout=20)
        best = target.getbestchainlock()['p384']
        assert_equal(best['proof'], good.hex())
        assert_equal(best['vrfoutput'], node.getbestchainlock()['p384']['vrfoutput'])
        assert_equal(target.getbestchainlock()['deciding'], 'bls')

        self.log.info("Another certificate for the same block is the same ChainLock: the node does not ask for it")
        self.offer_chainlock(peer, height, block_hash, None, expect_request=False)
        assert_equal(target.getbestchainlock()['p384']['proof'], good.hex())

        self.log.info("A ChainLock that comes before its block gets no role until the block's chain is known")
        self.bump_mocktime(1)
        tip = self.generate(node, 1, sync_fun=self.no_op)[0]
        height = node.getblockcount()
        self.wait_until(lambda: self.p384_chainlock_height(node) == height, timeout=30)
        block_hash = int(tip, 16)
        ahead = self.certificate(self.chainlock_sign_hash(height, block_hash), signers)
        with target.assert_debug_log(["verified and held: its block is not known"]):
            self.offer_chainlock(peer, height, block_hash, ahead)
        assert_equal(self.p384_chainlock_height(target), height - 1)
        assert peer.is_connected
        # the same again is not asked for while it is held
        self.offer_chainlock(peer, height, block_hash, None, expect_request=False)
        assert_equal(target.submitblock(node.getblock(tip, 0)), None)
        self.wait_until(lambda: self.p384_chainlock_height(target) == height, timeout=20)
        assert_equal(target.getbestchainlock()['p384']['proof'], ahead.hex())
        target.disconnect_p2ps()

        self.log.info("Reconnected, the target relays nothing that the others refuse and follows new ChainLocks")
        self.reconnect_isolated_node(1, 0)
        self.mine_without_dkg(1)
        tip = node.getbestblockhash()
        self.wait_for_chainlocked_block_all_nodes(tip)
        self.wait_until(lambda: all(self.p384_chainlock_height(n) == node.getblockcount() for n in self.nodes), timeout=30)
        for other in self.nodes:
            assert_equal(other.getbestchainlock()['p384']['vrfoutput'], node.getbestchainlock()['p384']['vrfoutput'])

    # ---- a quorum whose commitment a reorganisation replaces ----

    # ---- costs ----

    def count_instructions(self, node, action):
        """The user-space instructions the node executes while `action` runs. All threads but the
        one that reads the sockets: it checksums what it reads, and it spins on the socket of a
        peer that is being disconnected."""
        perf = subprocess.Popen(["perf", "stat", "--per-thread", "-x,", "-e", "instructions:u", "-p", str(node.process.pid)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        time.sleep(0.3)
        try:
            action()
        finally:
            perf.send_signal(signal.SIGINT)
            _, err = perf.communicate()
        counts = [line.split(',') for line in err.splitlines() if 'instructions' in line]
        return sum(int(fields[1]) for fields in counts if len(fields) > 2 and fields[1].isdigit() and not fields[0].startswith("d-net-"))

    def test_what_a_stranger_can_make_a_node_spend(self):
        """A peer that has proved no masternode key sends P-384 objects of the largest quorum's
        size to a masternode with the deployment in its signing stage. Nothing of them is
        decompressed before a check that costs nothing has passed, and what a connection can
        make the node verify is one evaluation."""
        if subprocess.run(["perf", "stat", "-e", "instructions:u", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
            self.log.warning("perf stat is not available: the costs of a stranger's messages are not measured")
            return
        self.log.info("What a peer without a masternode key can make a node spend on P-384 objects")
        node = self.member_nodes[1]
        point = p384.point_to_bytes(p384.G)
        evaluation = point + b'\x01' * 16 + (1).to_bytes(48, 'big')

        def certificate(signers, size=None):
            size = size or signers
            bits = sum(1 << i for i in range(signers)).to_bytes((size + 7) // 8, 'little')
            return ser_compact_size(size) + bits + evaluation * signers

        def bitset(size):
            return ser_compact_size(size) + b'\xff' * ((size + 7) // 8)

        def rand():
            return random.randbytes(32)

        quorum = ser_uint256(int(self.quorum_hash, 16))
        large = certificate(400)
        fitting = certificate(self.llmq_threshold, self.llmq_size)
        outpoint = ser_compact_size(1) + rand() + bytes(4)
        # name: (message name, payload maker, messages sent, whether the peer is disconnected for
        # them, the most the burst may cost: in M instructions, or a name whose cost it is compared with)
        cases = {
            "ping": (b"ping", lambda: random.randbytes(8), 50, False, None),
            "recovered signature, BLS, unknown quorum": (b"qsigrec", lambda: bytes([LLMQ_TEST]) + rand() + rand() + rand() + bytes(96), 50, False, None),
            "recovered signature, P-384, unknown quorum": (b"qsigrec", lambda: bytes([LLMQ_P384_CHAINLOCKS]) + rand() + rand() + rand() + fitting, 50, False,
                                                           "recovered signature, BLS, unknown quorum"),
            "recovered signature, P-384, 400 evaluations": (b"qsigrec", lambda: bytes([LLMQ_P384_CHAINLOCKS]) + quorum + rand() + rand() + large, 50, True, 5),
            # one evaluation is verified, with the public share of its signer derived for it
            "recovered signature, P-384, of the quorum, signed by nobody": (b"qsigrec", lambda: bytes([LLMQ_P384_CHAINLOCKS]) + quorum + rand() + rand() + fitting, 50, True, 60),
            "lock, BLS, unknown cycle": (b"isdlock", lambda: bytes([1]) + outpoint + rand() + rand() + bytes(96), 50, False, None),
            "lock, P-384, unknown cycle, 400 evaluations": (b"isdlock", lambda: bytes([2]) + outpoint + rand() + rand() + large, 50, False, "lock, BLS, unknown cycle"),
            "commitment, P-384, not asked for, 400 members": (b"qfcommit", lambda: struct.pack("<H", 5) + bytes([LLMQ_P384_CHAINLOCKS]) + rand() + bitset(400) + bitset(400) +
                                                              ser_compact_size(400) + point * 400 + large + ser_compact_size(400) + bytes(96) * 400, 20, True, 15),
            "share batch, P-384": (b"qbp384sigs", lambda: ser_compact_size(1) + bytes([1]) + ser_compact_size(32) + (bytes(2) + evaluation) * 32, 20, True, 5),
            "ChainLock, P-384, not asked for": (b"p384clsig", lambda: struct.pack("<i", 1000) + rand() + large, 20, True, 5),
        }
        measured = {}
        for name, (message, payload, count, banned, _) in cases.items():
            # the least of three bursts, each from a peer of its own: the node does other work too
            for _ in range(3):
                peer = node.add_p2p_connection(P2PInterface())
                messages = [msg_generic(message, payload()) for _ in range(count)]

                def exchange():
                    try:
                        for m in messages:
                            peer.send_message(m)
                        if banned:
                            peer.wait_for_disconnect(timeout=30)
                        else:
                            peer.sync_with_ping(timeout=30)
                    except IOError:
                        pass  # disconnected while it was still sending
                measured[name] = min(self.count_instructions(node, exchange), measured.get(name, float('inf')))
                assert_equal(peer.is_connected, not banned)
                node.disconnect_p2ps()
            self.log.info(f"  {name}: {count} messages of {len(messages[0].data)} bytes, {measured[name] / 1e6:.1f} M instructions, "
                          f"{'disconnected' if banned else 'still connected'}")
        for name, (_, _, _, _, bound) in cases.items():
            if bound is None:
                continue
            # what is dropped without a score costs what the BLS form of it costs; what is refused
            # costs a stated number of instructions for the whole connection
            most = 3 * measured[bound] + 5e6 if isinstance(bound, str) else bound * 1e6
            assert measured[name] <= most, f"{name}: {measured[name] / 1e6:.1f} M instructions, more than {most / 1e6:.1f} M"

    def test_what_a_member_can_make_a_node_spend(self):
        """A peer that has proved the key of a member of the quorum is the only one whose shares
        are read. What it can make the node spend, measured: shares that do not verify cost the
        connection, and the same again on every connection it opens (the score is the
        connection's: nothing follows the masternode); shares that verify cost one evaluation
        each, for as many sessions as a peer may have open."""
        if subprocess.run(["perf", "stat", "-e", "instructions:u", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
            self.log.warning("perf stat is not available: the costs of a member's messages are not measured")
            return
        self.log.info("What a peer with the key of a member can make a node spend on P-384 shares")
        node = self.member_nodes[0]
        others = [index for index in sorted(self.shares) if index != 0]

        def failing_shares():
            peer = self.member_peer(node)
            request_id, msg_hash = self.new_request()
            # valid proofs, of another message: every one of them fails
            other_hash = self.sign_hash(request_id, random.randbytes(32))
            shares = [(index, self.partial(index, other_hash)) for index in others]

            def exchange():
                peer.send_message(self.session(1, request_id, msg_hash))
                peer.send_message(self.share_batch(1, shares))
                peer.wait_for_disconnect(timeout=30)
            return self.count_instructions(node, exchange)
        failing = [failing_shares() for _ in range(3)]
        self.log.info(f"  {len(others)} shares that do not verify, on three connections of the same masternode: "
                      f"{', '.join(f'{cost / 1e6:.1f}' for cost in failing)} M instructions, disconnected each time")
        assert max(failing) <= len(others) * 60e6, failing

        peer = self.member_peer(node)
        count = 20

        def valid_shares():
            for session_id in range(10, 10 + count):
                request_id, msg_hash = self.new_request()
                peer.send_message(self.session(session_id, request_id, msg_hash))
                peer.send_message(self.share_batch(session_id, [(others[0], self.partial(others[0], self.sign_hash(request_id, msg_hash)))]))
            peer.sync_with_ping(timeout=30)
            # (verified on the share thread, after the message was read)
            time.sleep(1)
        valid = self.count_instructions(node, valid_shares)
        self.log.info(f"  {count} valid shares of {count} requests: {valid / 1e6:.1f} M instructions, {valid / count / 1e6:.1f} M each, still connected")
        assert peer.is_connected
        assert valid <= count * 60e6, valid
        node.disconnect_p2ps()

    def build_commitment(self, version, quorum_hash, members, dealing=None, bad_certificate=False, bad_signature=False):
        """A final commitment that every member signed, for a quorum key that the test dealt."""
        vvec, shares = dealing or tvrf.deal([random.randrange(1, p384.N) for _ in range(self.llmq_threshold)], self.llmq_size)
        vvec_bytes = b''.join(p384.point_to_bytes(point) for point in vvec)
        vvec_hash = hash256(ser_compact_size(self.llmq_threshold) + vvec_bytes)
        all_members = ser_compact_size(self.llmq_size) + bytes([(1 << self.llmq_size) - 1])
        commitment_hash = hash256(bytes([LLMQ_P384_CHAINLOCKS]) + ser_uint256(int(quorum_hash, 16)) + all_members +
                                  p384.point_to_bytes(vvec[0]) + vvec_hash)
        evals = {index: tvrf.evaluate(shares[index], commitment_hash, random.randrange(1, p384.N))
                 for index in range(self.llmq_threshold)}
        if bad_certificate:
            # the last evaluation is another member's
            evals[self.llmq_threshold - 1] = tvrf.evaluate(shares[self.llmq_threshold], commitment_hash, random.randrange(1, p384.N))
        cert = tvrf.ser_certificate(self.llmq_size, evals)
        sigs = b''.join(tvrf.ecdsa_sign(int(mn.keyOperatorP384, 16), commitment_hash, random.randrange(1, p384.N)) for mn in members)
        if bad_signature:
            # the first member's is of another hash: it fails before anything is counted for the quorum
            sigs = tvrf.ecdsa_sign(int(members[0].keyOperatorP384, 16), hash256(commitment_hash), random.randrange(1, p384.N)) + sigs[len(sigs) // len(members):]
        data = struct.pack("<H", version) + bytes([LLMQ_P384_CHAINLOCKS]) + ser_uint256(int(quorum_hash, 16))
        data += all_members + all_members + ser_compact_size(self.llmq_threshold) + vvec_bytes + cert
        data += ser_compact_size(self.llmq_size) + sigs
        return data, vvec, shares, vvec_hash

    def offer_commitment(self, peer, commitment):
        commitment_inv = int.from_bytes(hash256(commitment), 'little')
        peer.last_message.pop("getdata", None)
        peer.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, commitment_inv)]))
        peer.wait_for_getdata([commitment_inv])
        peer.send_message(msg_generic(b"qfcommit", commitment))

    def test_shares_across_a_replaced_commitment(self):
        """The network mines a commitment for a quorum, members take shares and recover a
        signature, and a reorganisation then mines another commitment for the same quorum hash,
        with another quorum key. What a node holds that was made under the first key goes: it
        uses the quorum that its chain has now, recovers the open request and the one it had
        recovered, and takes the new signature of a request whose old signature it held, also
        across a restart. Nobody is banned for what fitted the commitment it was made under."""
        node = self.nodes[0]
        threshold, size = self.llmq_threshold, self.llmq_size
        self.log.info("A reorganisation mines another commitment for the same quorum while signing sessions are open")
        # No ChainLock may hold the block that is to go
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        # Four of five members sign the first commitment, so that one signed by all five replaces it
        omitter = self.mninfo[0]
        omitter.get_node(self).quorum('dkgsimerror', 'commit-omit', 100)
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_p384_chainlocks", llmq_type=LLMQ_P384_CHAINLOCKS,
                                       expected_commitments=size - 1)
        omitter.get_node(self).quorum('dkgsimerror', 'commit-omit', 0)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()

        first = node.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)
        first_block = first['minedBlock']
        [first_commitment] = [tx['qcTx']['commitment'] for tx in node.getblock(first_block, 2)['tx']
                              if tx['type'] == 6 and tx['qcTx']['commitment']['llmqType'] == LLMQ_P384_CHAINLOCKS]
        assert_equal(first_commitment['signersCount'], size - 1)
        first_id = self.commitment_id(node, quorum_hash)
        members = [next(mn for mn in self.mninfo if mn.proTxHash == m['proTxHash']) for m in first['members']]
        first_shares = [int(mn.get_node(self).quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash, True)['secretKeyShare'], 16)
                        for mn in members]
        receiver_mn, restarted_mn = [mn for mn in members if mn is not omitter][:2]
        receiver, restarted = receiver_mn.get_node(self), restarted_mn.get_node(self)

        self.quorum_hash = quorum_hash
        open_request, recovered_request = self.new_request(), self.new_request()

        def shares_message(session_id, shares, request, indexes):
            sign_hash = self.sign_hash(*request)
            return self.share_batch(session_id, [(i, tvrf.evaluate(shares[i], sign_hash, random.randrange(1, p384.N))) for i in indexes])

        def recsig(n, request):
            return bytes.fromhex(n.quorum("getrecsig", LLMQ_P384_CHAINLOCKS, request[0][::-1].hex(), request[1][::-1].hex())['sig'])

        self.log.info("  under the first commitment a member holds shares of one request and recovers another")
        peer = self.member_peer(receiver)
        peer.send_message(self.session(1, *open_request, commitment=first_id))
        peer.send_message(shares_message(1, first_shares, open_request, range(threshold - 1)))
        peer.send_message(self.session(2, *recovered_request, commitment=first_id))
        peer.send_message(shares_message(2, first_shares, recovered_request, range(threshold)))
        self.wait_until(lambda: self.has_recsig(receiver, *recovered_request), timeout=20)
        assert peer.is_connected
        assert not self.has_recsig(receiver, *open_request)
        # another member opens its session for the open request, and will be behind when the chain changes
        lagging_mn = [mn for mn in members if mn is not receiver_mn and mn.get_node(self) is not receiver and
                      mn is not next(m for m in self.mninfo if m.get_node(self) is not receiver)][0]
        lagging = self.member_peer(receiver, lagging_mn.proTxHash)
        lagging.send_message(self.session(9, *open_request, commitment=first_id))
        lagging.sync_with_ping()
        first_recsig = recsig(receiver, recovered_request)
        # another member has that signature too, from a peer
        other_peer = restarted.add_p2p_connection(P2PInterface())
        other_peer.send_message(self.recovered_sig(*recovered_request, first_recsig))
        self.wait_until(lambda: self.has_recsig(restarted, *recovered_request), timeout=20)

        self.log.info("  the block with the commitment goes on both, and commitments that all five signed are offered")
        second_dealing = tvrf.deal([random.randrange(1, p384.N) for _ in range(threshold)], size)
        second_commitment, second_vvec, second_shares, second_id = self.build_commitment(first_commitment['version'], quorum_hash, members, second_dealing)
        receiver.invalidateblock(first_block)
        restarted.invalidateblock(first_block)

        # What the commitments relayed for one quorum may cost is bounded. Members that sign anew
        # each time, here with a certificate that fails, use it up: twice the quorum's size of
        # member signatures are verified, and then no relayed commitment with a new one
        crafted_dealing = tvrf.deal([random.randrange(1, p384.N) for _ in range(threshold)], size)
        # (what the DKG's own relay had this member verify for the quorum hash counts too, and
        # depends on which commitments reached it before it had built its own)
        verified = 0
        while True:
            crafted = self.build_commitment(first_commitment['version'], quorum_hash, members, crafted_dealing, bad_certificate=True)[0]
            sender = restarted.add_p2p_connection(P2PInterface())
            log_from = restarted.debug_log_size(mode="rb")
            self.offer_commitment(sender, crafted)
            outcome = self.wait_for_log_since(restarted, log_from, [b"is not valid", b"is not verified: relayed commitments for this quorum have had"])
            if outcome != b"is not valid":
                break
            sender.wait_for_disconnect()
            verified += 1
        assert 1 <= verified <= 2, f"{verified} commitments that members signed anew were verified"
        sender.sync_with_ping()
        assert sender.is_connected
        with restarted.assert_debug_log(["is not verified: relayed commitments for this quorum have had",
                                         f"evaluations verified, and it has {size} and {threshold} new ones"], timeout=20):
            self.offer_commitment(sender, second_commitment)
        sender.sync_with_ping()
        assert sender.is_connected
        # (it is not to hear of the other member's blocks before it has been down)
        restarted.setnetworkactive(False)
        self.wait_until(lambda: restarted.getconnectioncount() == 0)

        # A commitment that fails takes what else waits from its peer with it. That decides what
        # the peer gets verified, not whether this node gets a commitment that is valid: one
        # that is dropped that way is one the node does not have, and it asks the next peer
        # that announces it. Here a peer delivers the valid commitment right behind one that fails.
        self.drop_peer(receiver, peer)
        failing = self.build_commitment(first_commitment['version'], quorum_hash, members, crafted_dealing, bad_signature=True)[0]
        attacker = receiver.add_p2p_connection(P2PInterface())
        wanted = [int.from_bytes(hash256(c), 'little') for c in (failing, second_commitment)]
        attacker.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, inv) for inv in wanted]))
        attacker.wait_for_getdata(wanted)
        log_from = receiver.debug_log_size(mode="rb")
        attacker.send_raw_message(attacker.build_message(msg_generic(b"qfcommit", failing)) +
                                  attacker.build_message(msg_generic(b"qfcommit", second_commitment)))
        self.wait_for_log_since(receiver, log_from, [b"is not valid"])
        attacker.wait_for_disconnect()
        with open(receiver.debug_log_path, "rb") as log:
            log.seek(log_from)
            taken_from_attacker = b"VerifyPendingCommitment -- received commitment for quorum" in log.read()
        self.log.info(f"  the valid commitment behind a failing one of the same peer: {'verified before the other failed' if taken_from_attacker else 'dropped unverified with it'}")
        peer = self.member_peer(receiver)
        if taken_from_attacker:
            peer.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, wanted[1])]))
            peer.sync_with_ping()
        else:
            # The other member takes it from the next peer, on a thread of its own, and mines it
            with receiver.assert_debug_log(["CQuorumBlockProcessor::VerifyPendingCommitment -- received commitment for quorum"], timeout=20):
                self.offer_commitment(peer, second_commitment)
        assert peer.is_connected
        second_block = self.generate(receiver, 1, sync_fun=self.no_op)[0]
        self.generate(receiver, 8, sync_fun=self.no_op)
        second = receiver.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)
        assert_equal(second['minedBlock'], second_block)
        assert_equal(second['quorumPublicKey'], p384.point_to_bytes(second_vvec[0]).hex())
        assert second['quorumPublicKey'] != first['quorumPublicKey']
        assert_equal(self.commitment_id(receiver, quorum_hash), second_id)

        self.log.info("  the signature recovered under the first commitment is gone, and the request is not taken for signed")
        assert not self.has_recsig(receiver, *recovered_request)

        self.log.info("  what is sent in a session of the first commitment is set aside, and its sender is not banned")
        self.drop_peer(receiver, peer)
        old_chain_peer = self.member_peer(receiver)
        another_request = self.new_request()
        with receiver.assert_debug_log(["session of another commitment of quorum"], timeout=20):
            old_chain_peer.send_message(self.session(1, *another_request, commitment=first_id))
            old_chain_peer.send_message(shares_message(1, first_shares, another_request, range(threshold)))
            old_chain_peer.sync_with_ping()
        assert old_chain_peer.is_connected
        assert not self.has_recsig(receiver, *another_request)
        self.drop_peer(receiver, old_chain_peer)

        self.log.info("  shares of the quorum as it is now: the held shares of the first commitment are dropped, and both requests are recovered")
        peer = self.member_peer(receiver)
        peer.send_message(self.session(1, *open_request, commitment=second_id))
        with receiver.assert_debug_log([f"has another commitment than the {threshold - 1} shares held"], timeout=20):
            peer.send_message(shares_message(1, second_shares, open_request, [threshold - 1]))
        # The member that is behind answers in the session it opened under the first commitment.
        # Its shares are of that commitment whatever this node's chain has now: they are set
        # aside, not checked against the key of the second one, and it is not banned
        with receiver.assert_debug_log(["session of another commitment of quorum"], timeout=20):
            lagging.send_message(shares_message(9, first_shares, open_request, range(threshold)))
            lagging.sync_with_ping()
        assert lagging.is_connected
        assert not self.has_recsig(receiver, *open_request)
        peer.send_message(shares_message(1, second_shares, open_request, range(threshold, size)))
        self.wait_until(lambda: self.has_recsig(receiver, *open_request), timeout=20)
        assert peer.is_connected and lagging.is_connected
        _, evals = tvrf.parse_certificate(recsig(receiver, open_request))
        assert_equal(sorted(evals), list(range(threshold - 1, size))[:threshold])
        assert tvrf.verify_certificate(second_vvec, size, self.sign_hash(*open_request), recsig(receiver, open_request))

        peer.send_message(self.session(2, *recovered_request, commitment=second_id))
        peer.send_message(shares_message(2, second_shares, recovered_request, range(threshold)))
        self.wait_until(lambda: self.has_recsig(receiver, *recovered_request), timeout=20)
        assert peer.is_connected
        second_recsig = recsig(receiver, recovered_request)
        assert second_recsig != first_recsig
        assert tvrf.verify_certificate(second_vvec, size, self.sign_hash(*recovered_request), second_recsig)

        self.log.info("  a member that held the first signature and was down in between takes the second")
        assert self.has_recsig(restarted, *recovered_request)
        self.stop_node(restarted_mn.nodeIdx)
        self.start_masternode(restarted_mn)
        assert self.has_recsig(restarted, *recovered_request)
        # (a node that starts has no failed blocks: it is on the chain with the first commitment
        # again, and leaves it for one with more work)
        self.generate(receiver, 2, sync_fun=self.no_op)
        with restarted.assert_debug_log(["has another commitment than its 1 recovered signatures were made under"], timeout=30):
            for height in range(receiver.getblockheader(second_block)['height'], receiver.getblockcount() + 1):
                restarted.submitblock(receiver.getblock(receiver.getblockhash(height), 0))
        assert_equal(restarted.getbestblockhash(), receiver.getbestblockhash())
        assert not self.has_recsig(restarted, *recovered_request)
        other_peer = restarted.add_p2p_connection(P2PInterface())
        other_peer.send_message(self.recovered_sig(*recovered_request, second_recsig))
        self.wait_until(lambda: self.has_recsig(restarted, *recovered_request), timeout=20)
        assert other_peer.is_connected
        assert_equal(recsig(restarted, recovered_request), second_recsig)
        # the first one is a certificate of nothing now
        self.expect_ban(restarted, self.recovered_sig(*self.new_request(), first_recsig), "banning")
        receiver.disconnect_p2ps()
        restarted.disconnect_p2ps()


if __name__ == '__main__':
    LLMQP384P2PTest().main()
