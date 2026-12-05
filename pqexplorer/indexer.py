"""Follows the node's chain into the index, and keeps a view of the mempool and the tip."""

import logging
import threading
import time

from . import db as store
from .rpc import RpcError, RpcUnavailable

log = logging.getLogger("pqexplorer.indexer")

BATCH = 50
MEMPOOL_LIMIT = 1000
MEMPOOL_RECHECK = 50


class Mempool:
    """Unconfirmed transactions as the node last reported them, with what each address gains and loses"""

    def __init__(self):
        self.lock = threading.Lock()
        self.txs = {}
        self.order = []
        self.total = 0
        self.by_address = {}

    def snapshot(self):
        with self.lock:
            return [self.txs[txid] for txid in self.order], self.total

    def get(self, txid):
        with self.lock:
            return self.txs.get(txid)

    def for_address(self, address):
        with self.lock:
            return list(self.by_address.get(address, ()))

    def output(self, txid, n):
        with self.lock:
            tx = self.txs.get(txid)
        if tx is None or n >= len(tx["vout"]):
            return None
        script = tx["vout"][n]["scriptPubKey"]
        return {"value_sat": tx["vout"][n]["valueSat"], "address": script.get("address"), "type": script.get("type")}

    def replace(self, txs, order, total, resolve):
        by_address = {}
        for txid in order:
            tx = txs[txid]
            touched = {}
            for vin in tx["vin"]:
                prev = resolve(vin) if "txid" in vin else None
                if prev and prev["address"]:
                    touched.setdefault(prev["address"], [0, 0])[1] += prev["value_sat"]
            for out in tx["vout"]:
                address = out["scriptPubKey"].get("address")
                if address:
                    touched.setdefault(address, [0, 0])[0] += out["valueSat"]
            for address, (received, sent) in touched.items():
                by_address.setdefault(address, []).append({"txid": txid, "received_sat": received, "sent_sat": sent})
        with self.lock:
            self.txs, self.order, self.total, self.by_address = txs, order, total, by_address


class ChainState:
    """What the node last said about its tip, for the page header and the health endpoint"""

    def __init__(self):
        self.lock = threading.Lock()
        self.info = None
        self.indexed_height = -1
        self.node_ok = False
        self.error = "not connected to the node yet"
        self.updated = 0.0

    def set(self, **values):
        with self.lock:
            for key, value in values.items():
                setattr(self, key, value)
            self.updated = time.time()

    def get(self):
        with self.lock:
            return {"info": self.info, "indexed_height": self.indexed_height, "node_ok": self.node_ok,
                    "error": self.error, "updated": self.updated}


class Indexer:
    def __init__(self, rpc, db_path):
        self.rpc = rpc
        self.db_path = db_path
        self.db = None
        self.state = ChainState()
        self.mempool = Mempool()
        self.stop_event = threading.Event()

    def open(self):
        if self.db is not None:
            return
        self.db = store.connect(self.db_path)
        store.init(self.db)
        if store.get_meta(self.db, "schema") != store.SCHEMA_VERSION:
            with self.transaction():
                store.wipe(self.db)
                store.set_meta(self.db, "schema", store.SCHEMA_VERSION)
        row = store.tip(self.db)
        self.state.set(indexed_height=row["height"] if row else -1)

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def transaction(self):
        return Transaction(self.db)

    def check_chain(self):
        """A devnet that was started again from nothing has another genesis block: the index starts again too"""
        genesis = self.rpc.call("getblockhash", 0)
        known = store.get_meta(self.db, "genesis")
        if known != genesis:
            if known is not None:
                log.warning("the node is on another chain (genesis %s, index has %s): rebuilding the index", genesis, known)
            with self.transaction():
                store.wipe(self.db)
                store.set_meta(self.db, "genesis", genesis)

    def step(self):
        """One round: undo blocks the node no longer has, add up to BATCH new ones. True if the index moved."""
        info = self.rpc.call("getblockchaininfo")
        moved = False
        row = store.tip(self.db)
        while row is not None and (row["height"] > info["blocks"] or self.rpc.call("getblockhash", row["height"]) != row["hash"]):
            log.info("block %d %s is no longer on the node's chain: removing it", row["height"], row["hash"])
            with self.transaction():
                store.disconnect_block(self.db, row["height"])
            moved = True
            row = store.tip(self.db)
        height = row["height"] if row else -1
        tip_hash = row["hash"] if row else None
        for next_height in range(height + 1, min(info["blocks"], height + BATCH) + 1):
            try:
                block = self.rpc.call("getblock", self.rpc.call("getblockhash", next_height), 2)
            except RpcError:
                break  # the chain changed under us: the next round sorts it out
            if tip_hash is not None and block.get("previousblockhash") != tip_hash:
                break
            with self.transaction():
                store.connect_block(self.db, block)
            height, tip_hash, moved = next_height, block["hash"], True
        self.state.set(info=info, indexed_height=height, node_ok=True, error="")
        return moved, height >= info["blocks"]

    def refresh_mempool(self):
        txids = self.rpc.call("getrawmempool")
        total = len(txids)
        old, _ = self.mempool.snapshot()
        known = {tx["txid"]: tx for tx in old}
        txs, order = {}, []
        again = MEMPOOL_RECHECK
        for txid in txids[:MEMPOOL_LIMIT]:
            tx = known.get(txid)
            # An InstantSend lock comes a moment after the transaction: ask again until it is there
            recheck = tx is not None and not tx.get("instantlock_internal") and again > 0
            if tx is None or recheck:
                again -= recheck
                try:
                    fresh = self.rpc.call("getrawtransaction", txid, True)
                except RpcError:
                    continue  # mined or dropped since
                fresh["seen"] = tx["seen"] if tx else int(time.time())
                tx = fresh
            txs[txid] = tx
            order.append(txid)
        order.sort(key=lambda txid: -txs[txid]["seen"])

        def resolve(vin):
            parent = txs.get(vin["txid"])
            if parent is not None and vin["vout"] < len(parent["vout"]):
                out = parent["vout"][vin["vout"]]
                return {"value_sat": out["valueSat"], "address": out["scriptPubKey"].get("address")}
            return store.output(self.db, vin["txid"], vin["vout"])
        self.mempool.replace(txs, order, total, resolve)

    def run(self):
        self.open()
        checked = False
        while not self.stop_event.is_set():
            at_tip = True
            try:
                if not checked:
                    self.check_chain()
                    checked = True
                _, at_tip = self.step()
                if at_tip:
                    self.refresh_mempool()
            except (RpcUnavailable, RpcError) as e:
                log.warning("node: %s", e)
                self.state.set(node_ok=False, error=str(e))
                checked = False
                self.stop_event.wait(3)
                continue
            except store.IndexInconsistent as e:
                log.error("%s: rebuilding the index", e)
                with self.transaction():
                    store.wipe(self.db)
                continue
            if at_tip:
                self.stop_event.wait(1)

    def stop(self):
        self.stop_event.set()


class Transaction:
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.execute("BEGIN IMMEDIATE")

    def __exit__(self, kind, value, trace):
        self.db.execute("ROLLBACK" if kind else "COMMIT")
        return False
