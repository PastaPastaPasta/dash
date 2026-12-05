"""The explorer's own index of the chain, in SQLite.

One writer (the indexer) and any number of readers (one connection per request thread, WAL).
Every block is connected or disconnected in one transaction, so the index is always at a block
boundary and a restart continues where it stopped.
"""

import sqlite3
from decimal import Decimal

SCHEMA_VERSION = "3"
COIN = 100_000_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocks(
  height INTEGER PRIMARY KEY,
  hash TEXT NOT NULL UNIQUE,
  prev TEXT,
  time INTEGER,
  ntx INTEGER,
  size INTEGER,
  strippedsize INTEGER,
  weight INTEGER,
  n_pq INTEGER,
  n_special INTEGER,
  out_sat INTEGER,
  cb_version INTEGER,
  cb_cl_scheme INTEGER,
  cb_cl_diff INTEGER
);
CREATE TABLE IF NOT EXISTS txs(
  txid TEXT PRIMARY KEY,
  height INTEGER NOT NULL,
  idx INTEGER NOT NULL,
  type INTEGER,
  size INTEGER,
  vsize INTEGER,
  weight INTEGER,
  n_in INTEGER,
  n_out INTEGER,
  in_sat INTEGER,
  out_sat INTEGER,
  fee_sat INTEGER,
  pq_in INTEGER,
  pq_out INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS txs_height ON txs(height, idx);
CREATE INDEX IF NOT EXISTS txs_pq ON txs(height, idx) WHERE pq_in > 0 OR pq_out > 0;
CREATE INDEX IF NOT EXISTS txs_special ON txs(type, height, idx) WHERE type NOT IN (0, 5, 6);
CREATE TABLE IF NOT EXISTS outputs(
  txid TEXT NOT NULL,
  n INTEGER NOT NULL,
  height INTEGER NOT NULL,
  value_sat INTEGER NOT NULL,
  address TEXT,
  type TEXT,
  spent_txid TEXT,
  spent_vin INTEGER,
  spent_height INTEGER,
  PRIMARY KEY(txid, n)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS outputs_height ON outputs(height);
CREATE INDEX IF NOT EXISTS outputs_spent_height ON outputs(spent_height) WHERE spent_height IS NOT NULL;
CREATE INDEX IF NOT EXISTS outputs_unspent ON outputs(address, height) WHERE spent_txid IS NULL AND address IS NOT NULL;
CREATE TABLE IF NOT EXISTS addr_tx(
  address TEXT NOT NULL,
  height INTEGER NOT NULL,
  idx INTEGER NOT NULL,
  txid TEXT NOT NULL,
  received_sat INTEGER NOT NULL,
  sent_sat INTEGER NOT NULL,
  PRIMARY KEY(address, height, idx)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS addr_tx_height ON addr_tx(height);
"""

TABLES = ("blocks", "txs", "outputs", "addr_tx")


class IndexInconsistent(Exception):
    """The index does not have what the next block spends: it has to be rebuilt"""


def connect(path, *, readonly=False):
    if readonly:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10, check_same_thread=False)
    else:
        # the indexer opens it in the main thread and writes from its own
        db = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
    db.row_factory = sqlite3.Row
    return db


def init(db):
    db.executescript(SCHEMA)


def get_meta(db, key):
    row = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def set_meta(db, key, value):
    db.execute("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def wipe(db):
    for table in TABLES:
        db.execute(f"DELETE FROM {table}")


def tip(db):
    return db.execute("SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1").fetchone()


def to_sat(value):
    return int((Decimal(str(value)) * COIN).to_integral_value())


def is_zero_hex(value):
    return not value or set(value) == {"0"}


def connect_block(db, block):
    """Adds one block, given as `getblock <hash> 2` returns it"""
    height = block["height"]
    n_pq = n_special = 0
    block_out = 0
    tx_rows, out_rows, addr_rows = [], [], []
    pending = {}
    for idx, tx in enumerate(block["tx"]):
        txid = tx["txid"]
        touched = {}
        coinbase = bool(tx["vin"]) and "coinbase" in tx["vin"][0]
        in_sat = None
        pq_in = pq_out = 0
        if not coinbase:
            in_sat = 0
            for vin_n, vin in enumerate(tx["vin"]):
                key = (vin["txid"], vin["vout"])
                # An output made earlier in this block is not in the table yet
                at = pending.get(key)
                if at is not None:
                    prev = out_rows[at]
                    if prev[6] is not None:
                        raise IndexInconsistent(f"block {height}: {vin['txid']}:{vin['vout']} is spent twice")
                    value, address, kind = prev[3], prev[4], prev[5]
                    out_rows[at] = prev[:6] + (txid, vin_n, height)
                else:
                    row = db.execute("SELECT value_sat, address, type, spent_txid FROM outputs WHERE txid=? AND n=?", key).fetchone()
                    if row is None or row["spent_txid"] is not None:
                        raise IndexInconsistent(f"block {height}: input {vin['txid']}:{vin['vout']} of {txid} is not an unspent output of the index")
                    value, address, kind = row["value_sat"], row["address"], row["type"]
                    db.execute("UPDATE outputs SET spent_txid=?, spent_vin=?, spent_height=? WHERE txid=? AND n=?",
                               (txid, vin_n, height, *key))
                in_sat += value
                if kind == "pqmerkleroot":
                    pq_in += 1
                if address:
                    touched.setdefault(address, [0, 0])[1] += value
        out_sat = 0
        for out in tx["vout"]:
            script = out["scriptPubKey"]
            address, kind, value = script.get("address"), script.get("type"), out["valueSat"]
            pending[(txid, out["n"])] = len(out_rows)
            out_rows.append((txid, out["n"], height, value, address, kind, None, None, None))
            out_sat += value
            if kind == "pqmerkleroot":
                pq_out += 1
            if address:
                touched.setdefault(address, [0, 0])[0] += value
        fee = tx.get("fee")
        tx_rows.append((txid, height, idx, tx["type"], tx["size"], tx.get("vsize"), tx.get("weight"), len(tx["vin"]),
                        len(tx["vout"]), in_sat, out_sat, None if fee is None else to_sat(fee), pq_in, pq_out))
        addr_rows.extend((address, height, idx, txid, received, sent) for address, (received, sent) in touched.items())
        n_pq += bool(pq_in or pq_out)
        n_special += tx["type"] not in (0, 5, 6)
        block_out += out_sat
    cb = block.get("cbTx") or {}
    has_lock = not is_zero_hex(cb.get("bestCLSignature")) or not is_zero_hex(cb.get("bestCLProof"))
    db.execute("INSERT INTO blocks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
        height, block["hash"], block.get("previousblockhash"), block["time"], len(block["tx"]), block["size"],
        block.get("strippedsize"), block.get("weight"), n_pq, n_special, block_out, cb.get("version"),
        cb.get("bestCLScheme", 0) if has_lock else None, cb.get("bestCLHeightDiff") if has_lock else None))
    db.executemany("INSERT INTO txs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", tx_rows)
    db.executemany("INSERT INTO outputs VALUES(?,?,?,?,?,?,?,?,?)", out_rows)
    db.executemany("INSERT INTO addr_tx VALUES(?,?,?,?,?,?)", addr_rows)


def disconnect_block(db, height):
    """Removes the block at the top of the index"""
    db.execute("UPDATE outputs SET spent_txid=NULL, spent_vin=NULL, spent_height=NULL WHERE spent_height=?", (height,))
    for table in ("outputs", "addr_tx", "txs", "blocks"):
        db.execute(f"DELETE FROM {table} WHERE height=?", (height,))


# ---- reads

def block_by_height(db, height):
    return db.execute("SELECT * FROM blocks WHERE height=?", (height,)).fetchone()


def block_by_hash(db, block_hash):
    return db.execute("SELECT * FROM blocks WHERE hash=?", (block_hash,)).fetchone()


def blocks_before(db, before, limit):
    """Blocks below `before` (or from the top), newest first"""
    if before is None:
        return db.execute("SELECT * FROM blocks ORDER BY height DESC LIMIT ?", (limit,)).fetchall()
    return db.execute("SELECT * FROM blocks WHERE height < ? ORDER BY height DESC LIMIT ?", (before, limit)).fetchall()


def block_txs(db, height, offset, limit):
    return db.execute("SELECT * FROM txs WHERE height=? ORDER BY idx LIMIT ? OFFSET ?", (height, limit, offset)).fetchall()


def tx(db, txid):
    return db.execute("SELECT * FROM txs WHERE txid=?", (txid,)).fetchone()


def tx_outputs(db, txid):
    return db.execute("SELECT * FROM outputs WHERE txid=? ORDER BY n", (txid,)).fetchall()


def output(db, txid, n):
    return db.execute("SELECT * FROM outputs WHERE txid=? AND n=?", (txid, n)).fetchone()


def recent_pq_txs(db, limit, before=None):
    where = "(pq_in > 0 OR pq_out > 0)"
    if before is None:
        return db.execute(f"SELECT * FROM txs WHERE {where} ORDER BY height DESC, idx DESC LIMIT ?", (limit,)).fetchall()
    return db.execute(f"SELECT * FROM txs WHERE {where} AND (height, idx) < (?, ?) ORDER BY height DESC, idx DESC LIMIT ?",
                      (*before, limit)).fetchall()


def recent_special_txs(db, limit):
    return db.execute("SELECT * FROM txs WHERE type NOT IN (0, 5, 6) ORDER BY height DESC, idx DESC LIMIT ?", (limit,)).fetchall()


def address_summary(db, address):
    totals = db.execute("SELECT COALESCE(SUM(received_sat), 0) AS received, COALESCE(SUM(sent_sat), 0) AS sent, COUNT(*) AS txs "
                        "FROM addr_tx WHERE address=?", (address,)).fetchone()
    unspent = db.execute("SELECT COALESCE(SUM(value_sat), 0) AS balance, COUNT(*) AS utxos FROM outputs "
                         "WHERE address=? AND spent_txid IS NULL", (address,)).fetchone()
    return {"received": totals["received"], "sent": totals["sent"], "txs": totals["txs"],
            "balance": unspent["balance"], "utxos": unspent["utxos"]}


def address_utxos(db, address, limit):
    return db.execute("SELECT * FROM outputs WHERE address=? AND spent_txid IS NULL ORDER BY height DESC, txid, n LIMIT ?",
                      (address, limit)).fetchall()


def address_history(db, address, limit, before=None):
    if before is None:
        return db.execute("SELECT * FROM addr_tx WHERE address=? ORDER BY height DESC, idx DESC LIMIT ?", (address, limit)).fetchall()
    return db.execute("SELECT * FROM addr_tx WHERE address=? AND (height, idx) < (?, ?) ORDER BY height DESC, idx DESC LIMIT ?",
                      (address, *before, limit)).fetchall()


def counts(db):
    row = db.execute("SELECT COUNT(*) AS blocks FROM blocks").fetchone()
    pq = db.execute("SELECT COUNT(*) AS n FROM txs WHERE pq_in > 0 OR pq_out > 0").fetchone()
    return {"blocks": row["blocks"], "pq_txs": pq["n"]}
