#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What the tests of ChainLock certificates (deployment "pqcl") share."""

from test_framework.test_framework import BitcoinTestFramework, DashTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ZERO_SIG = "00" * 96


class PQCLTestFramework(DashTestFramework):
    #: Blocks one attestation quorum serves; a test sets it to what it passes in -pqclparams
    CYCLE = 8

    def set_test_params(self):
        """Tests using this framework must override this method."""
        raise NotImplementedError

    def run_test(self):
        """Tests using this framework must override this method."""
        raise NotImplementedError

    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--scheme", dest="scheme", default="mldsa65", choices=["mldsa65", "xmss"],
                            help="Signature scheme of the certificates (default: %(default)s)")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def plain_node(self):
        mn_indices = {mn.nodeIdx for mn in self.mninfo}
        return next(node for i, node in enumerate(self.nodes) if i != 0 and i not in mn_indices)

    def mine(self, count=1, nodes=None, miner=None):
        """Mine on node 0 (or `miner`) and wait for the given nodes (default: all) to have the tip
        and to have acted on it: what a node counts or forgets when its tip changes, it has."""
        self.bump_mocktime(count, nodes=nodes)

        def sync():
            self.sync_blocks(nodes)
            for node in nodes or self.nodes:
                node.syncwithvalidationinterfacequeue()
        return self.generate(miner or self.nodes[0], count, sync_fun=sync)

    def connect_running(self, a, b):
        """connect_nodes() of the Dash framework talks to every masternode, also a stopped one."""
        BitcoinTestFramework.connect_nodes(self, a, b)

    def ensure_connected(self, a, b):
        """Connect a to b unless they are connected, in either direction."""
        if not any(f"testnode{b}" in peer["subver"] for peer in self.nodes[a].getpeerinfo()):
            self.connect_running(a, b)

    def mine_transactions(self, nodes=None):
        """Mine what is in the mempool. With ChainLocks on, miners leave out transactions that
        are neither InstantSend-locked nor ten minutes old."""
        self.bump_mocktime(10 * 60 + 1, nodes=nodes)
        block_hash = self.mine(1, nodes)[0]
        assert_equal(self.nodes[0].getrawmempool(), [])
        return block_hash

    def key_dir(self, node, key_id):
        return node.datadir_path / self.chain / "pqcl" / "keys" / key_id

    def new_registration(self, mn):
        """Generate a key on the masternode and its registration. Returns (key, registration hex).
        The key carries its journal as it was right after generation: what a backup of the whole
        node made at that moment puts back."""
        node = mn.get_node(self)
        key = node.pqcl("keygen", self.options.scheme, 10)
        key["journalAfterKeygen"] = (self.key_dir(node, key["keyId"]) / "journal.dat").read_bytes()
        key["registration"] = node.pqcl("registration", mn.proTxHash, key["keyId"])["registration"]
        return key, key["registration"]

    def register_key(self, mn, expect_error=None):
        """Generate a key on the masternode, register it from the controller wallet with the operator key."""
        key, registration = self.new_registration(mn)
        if expect_error is not None:
            assert_raises_rpc_error(-1, expect_error, self.nodes[0].protx, "pqcl_register", mn.proTxHash,
                                    registration, mn.keyOperator, self.fee_addr)
            return key
        self.nodes[0].protx("pqcl_register", mn.proTxHash, registration, mn.keyOperator, self.fee_addr)
        return key

    def prepare_rotation(self, pro_tx_hash, registration, key_node, expiry=None):
        """A replacement of the masternode's key by the registration's, paid for by the controller
        wallet and authorised by the key in the slot, which `key_node` holds. Returns the
        prepared transaction and the authorisation: what "protx pqcl_submit" takes."""
        prepared = self.nodes[0].protx("pqcl_prepare_rotate", pro_tx_hash, registration, self.fee_addr,
                                       *([] if expiry is None else [expiry]))
        return prepared, key_node.pqcl("authorize", prepared)["authorization"]

    def rotate_key(self, pro_tx_hash, registration, key_node, expiry=None, submit=True):
        return self.nodes[0].protx("pqcl_submit", *self.prepare_rotation(pro_tx_hash, registration, key_node, expiry), submit)

    def prepare_exit(self, pro_tx_hash, key_node, expiry=None, scheme=None):
        """The same for the transaction by which the masternode's key leaves its slot."""
        prepared = self.nodes[0].protx("pqcl_prepare_exit", pro_tx_hash, scheme or self.options.scheme, self.fee_addr,
                                       *([] if expiry is None else [expiry]))
        return prepared, key_node.pqcl("authorize", prepared)["authorization"]

    def exit_key(self, pro_tx_hash, key_node, expiry=None, scheme=None, submit=True):
        return self.nodes[0].protx("pqcl_submit", *self.prepare_exit(pro_tx_hash, key_node, expiry, scheme), submit)

    def registered_key(self, mn, node=None):
        keys = (node or self.nodes[0]).protx("info", mn.proTxHash)["state"].get("attestationKeys", [])
        return next((key for key in keys if key["scheme"] == self.options.scheme), None)

    def wait_for_cert(self, block_hash, nodes=None, timeout=30):
        height = self.nodes[0].getblock(block_hash)["height"]

        def has_cert(node):
            try:
                return node.pqcl("getcert", height)["blockHash"] == block_hash
            except Exception:
                return False
        for node in nodes or self.nodes:
            self.wait_until(lambda: has_cert(node), timeout=timeout)

    def mine_until_attested(self, nodes=None, max_blocks=None):
        """Mine until a block gets a certificate; return its hash. The first tip after a signer
        first holds a quorum seat is not attested (its restart floor), so this may take a few."""
        for _ in range(max_blocks or 4 * self.CYCLE):
            block_hash = self.mine(1, nodes)[0]
            try:
                self.wait_for_cert(block_hash, nodes, timeout=4)
                return block_hash
            except AssertionError:
                continue
        raise AssertionError("no certificate formed")
