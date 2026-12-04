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
import struct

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

        self.test_shares_from_a_peer()
        self.test_recovered_sigs_from_a_peer()
        self.test_chainlocks_from_a_peer()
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

    def session(self, session_id, request_id, msg_hash):
        """Announces a signing session, as a member does before it sends shares for it."""
        return msg_generic(b"qsigsesann", ser_compact_size(1) + bytes([session_id, LLMQ_P384_CHAINLOCKS]) +
                           ser_uint256(int(self.quorum_hash, 16)) + request_id + msg_hash)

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

    def build_commitment(self, version, quorum_hash, members):
        """A final commitment that every member signed, for a quorum key that the test dealt."""
        coefficients = [random.randrange(1, p384.N) for _ in range(self.llmq_threshold)]
        vvec, shares = tvrf.deal(coefficients, self.llmq_size)
        vvec_bytes = b''.join(p384.point_to_bytes(point) for point in vvec)
        vvec_hash = hash256(ser_compact_size(self.llmq_threshold) + vvec_bytes)
        all_members = ser_compact_size(self.llmq_size) + bytes([(1 << self.llmq_size) - 1])
        commitment_hash = hash256(bytes([LLMQ_P384_CHAINLOCKS]) + ser_uint256(int(quorum_hash, 16)) + all_members +
                                  p384.point_to_bytes(vvec[0]) + vvec_hash)
        cert = tvrf.ser_certificate(self.llmq_size, {index: tvrf.evaluate(shares[index], commitment_hash, random.randrange(1, p384.N))
                                                     for index in range(self.llmq_threshold)})
        sigs = b''.join(tvrf.ecdsa_sign(int(mn.keyOperatorP384, 16), commitment_hash, random.randrange(1, p384.N)) for mn in members)
        data = struct.pack("<H", version) + bytes([LLMQ_P384_CHAINLOCKS]) + ser_uint256(int(quorum_hash, 16))
        data += all_members + all_members + ser_compact_size(self.llmq_threshold) + vvec_bytes + cert
        data += ser_compact_size(self.llmq_size) + sigs
        return data, vvec, shares

    def test_shares_across_a_replaced_commitment(self):
        """The network mines a commitment for a quorum, a member takes shares for a request, and a
        reorganisation then mines another commitment for the same quorum hash, with another quorum
        key. The member uses the quorum that its chain has now, and the shares it holds from before
        do not keep the request from being recovered."""
        node = self.nodes[0]
        self.log.info("A reorganisation mines another commitment for the same quorum while a signing session is open")
        # No ChainLock may hold the block that is to go
        node.sporkupdate("SPORK_19_CHAINLOCKS_ENABLED", 4070908800)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 0)
        self.wait_for_sporks_same()
        # Four of five members sign the first commitment, so that one signed by all five replaces it
        omitter = self.mninfo[0]
        omitter.get_node(self).quorum('dkgsimerror', 'commit-omit', 100)
        quorum_hash = self.mine_quorum(llmq_type_name="llmq_p384_chainlocks", llmq_type=LLMQ_P384_CHAINLOCKS,
                                       expected_commitments=self.llmq_size - 1)
        omitter.get_node(self).quorum('dkgsimerror', 'commit-omit', 0)
        node.sporkupdate("SPORK_17_QUORUM_DKG_ENABLED", 4070908800)
        self.wait_for_sporks_same()

        first = node.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)
        first_block = first['minedBlock']
        [first_commitment] = [tx['qcTx']['commitment'] for tx in node.getblock(first_block, 2)['tx']
                              if tx['type'] == 6 and tx['qcTx']['commitment']['llmqType'] == LLMQ_P384_CHAINLOCKS]
        assert_equal(first_commitment['signersCount'], self.llmq_size - 1)
        members = [next(mn for mn in self.mninfo if mn.proTxHash == m['proTxHash']) for m in first['members']]
        first_shares = [int(mn.get_node(self).quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash, True)['secretKeyShare'], 16)
                        for mn in members]
        receiver = next(mn for mn in members if mn is not omitter).get_node(self)

        self.quorum_hash = quorum_hash
        request_id, msg_hash = self.new_request()
        sign_hash = self.sign_hash(request_id, msg_hash)

        def shares_message(shares, indexes):
            return self.share_batch(1, [(i, tvrf.evaluate(shares[i], sign_hash, random.randrange(1, p384.N))) for i in indexes])

        peer = self.member_peer(receiver)
        peer.send_message(self.session(1, request_id, msg_hash))
        peer.send_message(shares_message(first_shares, range(self.llmq_threshold - 1)))
        peer.sync_with_ping()
        assert peer.is_connected
        assert not self.has_recsig(receiver, request_id, msg_hash)

        # On the receiver the block with the commitment goes, and a commitment that all five signed takes its place
        second_commitment, second_vvec, second_shares = self.build_commitment(first_commitment['version'], quorum_hash, members)
        receiver.invalidateblock(first_block)
        commitment_inv = int.from_bytes(hash256(second_commitment), 'little')
        peer.last_message.pop("getdata", None)
        peer.send_message(msg_inv([CInv(MSG_QUORUM_FINAL_COMMITMENT, commitment_inv)]))
        peer.wait_for_getdata([commitment_inv])
        peer.send_message(msg_generic(b"qfcommit", second_commitment))
        peer.sync_with_ping()
        assert peer.is_connected
        second_block = self.generate(receiver, 1, sync_fun=self.no_op)[0]
        self.generate(receiver, 8, sync_fun=self.no_op)
        second = receiver.quorum('info', LLMQ_P384_CHAINLOCKS, quorum_hash)
        assert_equal(second['minedBlock'], second_block)
        assert_equal(second['quorumPublicKey'], p384.point_to_bytes(second_vvec[0]).hex())
        assert second['quorumPublicKey'] != first['quorumPublicKey']

        # Shares of the quorum as it is now. With the first of them the receiver holds a threshold
        # of shares, the lowest of which are the two from before and make no certificate. Left in
        # place they would be taken again with every share that follows.
        peer = self.member_peer(receiver)
        peer.send_message(self.session(1, request_id, msg_hash))
        with receiver.assert_debug_log([f"own certificate is invalid, dropping {self.llmq_threshold - 1} of {self.llmq_threshold} shares"]):
            peer.send_message(shares_message(second_shares, range(self.llmq_threshold - 1, self.llmq_size)))
            self.wait_until(lambda: self.has_recsig(receiver, request_id, msg_hash), timeout=20)
        assert peer.is_connected
        recsig = receiver.quorum("getrecsig", LLMQ_P384_CHAINLOCKS, request_id[::-1].hex(), msg_hash[::-1].hex())
        _, evals = tvrf.parse_certificate(bytes.fromhex(recsig['sig']))
        assert_equal(sorted(evals), list(range(self.llmq_threshold - 1, self.llmq_size))[:self.llmq_threshold])
        assert tvrf.verify_certificate(second_vvec, self.llmq_size, sign_hash, bytes.fromhex(recsig['sig']))
        receiver.disconnect_p2ps()


if __name__ == '__main__':
    LLMQP384P2PTest().main()
