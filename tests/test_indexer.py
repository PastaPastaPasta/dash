"""The indexer against answers recorded from a regtest node, through a reorganisation."""

import logging
import os
import sqlite3
import tempfile
import unittest

from support import ReorgNode

from pqexplorer import db as store
from pqexplorer import indexer as indexer_module
from pqexplorer.indexer import Indexer

COIN = 100_000_000


def dump(path):
    """Every row of every table, to compare two indexes"""
    db = sqlite3.connect(path)
    try:
        return {table: db.execute(f"SELECT * FROM {table} ORDER BY 1, 2, 3").fetchall() for table in store.TABLES}
    finally:
        db.close()


class IndexerTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.node = ReorgNode()
        self.objects = self.node.fixture["objects"]
        self.made = []
        self.indexer = self.make("index.sqlite")
        logging.disable(logging.CRITICAL)

    def tearDown(self):
        logging.disable(logging.NOTSET)
        for indexer in self.made:
            indexer.close()
        self.dir.cleanup()

    def make(self, name, node=None):
        indexer = Indexer(node or self.node, os.path.join(self.dir.name, name))
        self.made.append(indexer)
        indexer.open()
        indexer.check_chain()
        return indexer

    def sync(self, indexer=None):
        indexer = indexer or self.indexer
        for _ in range(100):
            if indexer.step()[1]:
                indexer.refresh_mempool()
                return
        self.fail("the indexer did not reach the tip")

    def summary(self, address):
        return store.address_summary(self.indexer.db, address)

    def test_follows_the_chain_and_indexes_every_kind_of_address(self):
        self.node.at("chain a")
        self.sync()
        db = self.indexer.db
        tip = store.tip(db)
        self.assertEqual((tip["height"], tip["hash"]), (113, self.node.step["hashes"][113]))
        self.assertEqual(self.indexer.state.get()["indexed_height"], 113)
        for kind, address in self.objects["addresses"].items():
            self.assertTrue(address.startswith("dsrt1z"), address)
            # funded with 10 and spent whole
            self.assertEqual(self.summary(address), {"received": 10 * COIN, "sent": 10 * COIN, "txs": 2, "balance": 0, "utxos": 0}, kind)
            funding = store.output(db, self.objects["funding"][kind], next(
                o["n"] for o in store.tx_outputs(db, self.objects["funding"][kind]) if o["address"] == address))
            self.assertEqual((funding["type"], funding["spent_txid"], funding["spent_height"]), ("pqmerkleroot", self.objects["spends"][kind], 112))
        self.assertEqual(self.summary(self.objects["onward"]), {"received": 5 * 599_000_000, "sent": 0, "txs": 5, "balance": 5 * 599_000_000, "utxos": 5})
        self.assertEqual(self.summary(self.objects["legacy"])["balance"], 5 * 4 * COIN)
        for kind, txid in self.objects["spends"].items():
            row = store.tx(db, txid)
            self.assertEqual((row["height"], row["pq_in"], row["pq_out"], row["fee_sat"]), (112, 1, 1, 1_000_000), kind)
            node_tx = self.node.fixture["transactions"][txid]
            self.assertEqual((row["size"], row["vsize"], row["weight"]), (node_tx["size"], node_tx["vsize"], node_tx["weight"]))
        block = store.block_by_height(db, 112)
        node_block = self.node.fixture["blocks"][block["hash"]]
        self.assertEqual((block["n_pq"], block["ntx"], block["size"], block["strippedsize"], block["weight"]),
                         (5, 6, node_block["size"], node_block["strippedsize"], node_block["weight"]))
        self.assertEqual([r["txid"] for r in store.recent_pq_txs(db, 5)], [t["txid"] for t in reversed(node_block["tx"][1:])])

    def test_coinbase_outputs_and_totals(self):
        self.node.at("funded")
        self.sync()
        db = self.indexer.db
        miner = self.objects["miner"]
        unspent = db.execute("SELECT COALESCE(SUM(value_sat), 0) FROM outputs WHERE spent_txid IS NULL").fetchone()[0]
        created = db.execute("SELECT COALESCE(SUM(out_sat), 0) FROM txs WHERE n_in = 1 AND in_sat IS NULL").fetchone()[0]
        fees = db.execute("SELECT COALESCE(SUM(fee_sat), 0) FROM txs WHERE in_sat IS NOT NULL").fetchone()[0]
        # every coin that exists came from a coinbase, and a coinbase pays out the subsidy and the fees
        self.assertEqual(unspent, created - fees)
        self.assertGreater(self.summary(miner)["utxos"], 100)

    def test_reorganisation_undoes_and_redoes_the_spends(self):
        self.node.at("chain a")
        self.sync()
        a_hashes = self.node.step["hashes"]

        self.node.at("chain b, spends back in the mempool")
        self.sync()
        db = self.indexer.db
        b_hashes = self.node.step["hashes"]
        self.assertNotEqual(a_hashes[112], b_hashes[112])
        self.assertEqual([store.block_by_height(db, h)["hash"] for h in (111, 112, 113, 114)], b_hashes[111:115])
        self.assertIsNone(store.block_by_hash(db, a_hashes[112]))
        self.assertIsNone(store.block_by_hash(db, a_hashes[113]))
        for kind, address in self.objects["addresses"].items():
            self.assertIsNone(store.tx(db, self.objects["spends"][kind]))
            self.assertEqual(self.summary(address), {"received": 10 * COIN, "sent": 0, "txs": 1, "balance": 10 * COIN, "utxos": 1}, kind)
            pending = self.indexer.mempool.for_address(address)
            self.assertEqual([(p["txid"], p["received_sat"], p["sent_sat"]) for p in pending], [(self.objects["spends"][kind], 0, 10 * COIN)])
        self.assertEqual(self.summary(self.objects["onward"])["txs"], 0)
        self.assertEqual(sum(p["received_sat"] for p in self.indexer.mempool.for_address(self.objects["onward"])), 5 * 599_000_000)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM outputs WHERE height > 111 AND height < 115 AND spent_txid IS NOT NULL").fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM outputs WHERE spent_height > 114").fetchone()[0], 0)

        self.node.at("chain b, spends mined again")
        self.sync()
        for kind, address in self.objects["addresses"].items():
            self.assertEqual(store.tx(db, self.objects["spends"][kind])["height"], 115)
            self.assertEqual(self.summary(address)["balance"], 0)
            self.assertEqual(self.indexer.mempool.for_address(address), [])
        self.assertEqual(self.summary(self.objects["onward"])["balance"], 5 * 599_000_000)

    def test_an_index_that_went_through_the_reorganisation_equals_a_fresh_one(self):
        for name in ("spends in the mempool", "chain a", "chain b, spends back in the mempool", "chain b, spends mined again"):
            self.node.at(name)
            self.sync()
        fresh_node = ReorgNode(self.node.fixture).at("chain b, spends mined again")
        fresh = self.make("fresh.sqlite", fresh_node)
        self.sync(fresh)
        self.assertEqual(dump(self.indexer.db_path), dump(fresh.db_path))

    def test_resumes_where_it_stopped(self):
        self.node.at("chain a")
        self.indexer.step()
        self.assertEqual(store.tip(self.indexer.db)["height"], indexer_module.BATCH - 1)
        self.indexer.close()
        again = self.make("index.sqlite")
        self.assertEqual(again.state.get()["indexed_height"], indexer_module.BATCH - 1)
        before = len(self.node.calls)
        self.sync(again)
        fetched = [params[0] for method, params in self.node.calls[before:] if method == "getblock"]
        self.assertEqual(fetched, self.node.step["hashes"][indexer_module.BATCH:])
        fresh = self.make("fresh.sqlite", ReorgNode(self.node.fixture).at("chain a"))
        self.sync(fresh)
        self.assertEqual(dump(again.db_path), dump(fresh.db_path))

    def test_a_block_is_indexed_whole_or_not_at_all(self):
        self.node.at("chain a")
        self.sync()
        before = dump(self.indexer.db_path)
        block = dict(self.node.fixture["blocks"][self.node.step["hashes"][112]])
        block["height"] = 114
        block["hash"] = "00" * 32
        # its inputs are spent already: the block cannot be added, and nothing of it stays
        with self.assertRaises(store.IndexInconsistent):
            with self.indexer.transaction():
                store.connect_block(self.indexer.db, block)
        self.assertEqual(dump(self.indexer.db_path), before)

    def test_another_chain_starts_the_index_again(self):
        self.node.at("chain a")
        self.sync()
        store.set_meta(self.indexer.db, "genesis", "11" * 32)
        self.indexer.check_chain()
        self.assertIsNone(store.tip(self.indexer.db))
        self.sync()
        self.assertEqual(store.tip(self.indexer.db)["height"], 113)


if __name__ == "__main__":
    unittest.main()
