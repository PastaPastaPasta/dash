"""The faucet: one fixed amount to one address, within limits kept in SQLite.

The amount comes from configuration and nothing a visitor sends reaches the wallet except an
address that the node has validated and returned in its own spelling.
"""

import contextlib
import ipaddress
import sqlite3
import threading
import time
from decimal import Decimal

from .db import COIN
from .rpc import RpcError, RpcUnavailable, TtlCache

SCHEMA = """
CREATE TABLE IF NOT EXISTS payouts(
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  address TEXT NOT NULL,
  client TEXT NOT NULL,
  amount_sat INTEGER NOT NULL,
  status TEXT NOT NULL,
  txid TEXT
);
CREATE INDEX IF NOT EXISTS payouts_address ON payouts(address, ts);
CREATE INDEX IF NOT EXISTS payouts_client ON payouts(client, ts);
CREATE INDEX IF NOT EXISTS payouts_ts ON payouts(ts);
"""
DAY = 24 * 3600
# A payout that failed for certain does not count against any limit. One whose outcome is not
# known (the node did not answer after the request was sent) counts as paid.
COUNTED = "status IN ('sent', 'pending', 'unknown')"


class Refused(Exception):
    """The request is not served; the message is for the visitor"""

    def __init__(self, message, retry_after=None):
        super().__init__(message)
        self.message = message
        self.retry_after = retry_after


def client_key(ip):
    """Requests are limited by IPv4 address or by IPv6 /64"""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False).network_address) + "/64"
    return str(address)


def wait_text(seconds):
    seconds = max(1, int(seconds))
    if seconds >= 3600:
        hours = (seconds + 3599) // 3600
        return f"{hours} hour{'s' if hours != 1 else ''}"
    minutes = (seconds + 59) // 60
    return f"{minutes} minute{'s' if minutes != 1 else ''}"


class Faucet:
    def __init__(self, cfg, node, wallet_rpc, db_path, clock=time.time):
        self.cfg = cfg
        self.node = node
        self.wallet = wallet_rpc
        self.db_path = db_path
        self.clock = clock
        self.lock = threading.Lock()
        self.cache = TtlCache()
        self.amount_sat = int(cfg.faucet_amount * COIN)
        self.cap_sat = int(cfg.faucet_daily_cap * COIN)
        db = sqlite3.connect(self.db_path)
        db.executescript(SCHEMA)
        db.close()

    @contextlib.contextmanager
    def connect(self):
        """A connection whose work is committed at the end, or undone if the block raises"""
        db = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def paid_today(self, db, now):
        return db.execute(f"SELECT COALESCE(SUM(amount_sat), 0) AS s FROM payouts WHERE ts > ? AND {COUNTED}", (now - DAY,)).fetchone()["s"]

    def status(self):
        def balance():
            try:
                return self.wallet.call("getbalances")["mine"]["trusted"]
            except (RpcError, RpcUnavailable, KeyError, TypeError):
                return None
        with self.connect() as db:
            paid = self.paid_today(db, int(self.clock()))
        return {"balance": self.cache.get("balance", 10, balance), "paid_today_sat": paid,
                "left_today_sat": max(0, self.cap_sat - paid)}

    def validate(self, text):
        """The address in the node's spelling, or Refused"""
        text = (text or "").strip()
        if not text:
            raise Refused("Enter an address.")
        if len(text) > 120 or not text.isascii() or not text.isalnum():
            raise Refused("That is not an address: an address is made of letters and digits only.")
        info = self.node.address(text)
        if info is None:
            raise Refused("The node is not answering right now. Try again in a moment.")
        if not info.get("isvalid"):
            raise Refused(f"The node does not accept this address: {info.get('error') or 'not valid on this network'}.")
        if info.get("isplatform"):
            raise Refused("This is a Platform address. The faucet pays to addresses of the core chain.")
        address = info.get("address")
        if not isinstance(address, str) or not address.isalnum() or len(address) > 120:
            raise Refused("The node did not return a usable address.")
        return address

    def request(self, text, ip):
        """Pays the fixed amount to the address. Returns the transaction id, or raises Refused."""
        address = self.validate(text)
        client = client_key(ip)
        now = int(self.clock())
        with self.lock:
            with self.connect() as db:
                last = db.execute(f"SELECT MAX(ts) AS ts FROM payouts WHERE address=? AND {COUNTED}", (address,)).fetchone()["ts"]
                if last is not None and now - last < self.cfg.faucet_address_cooldown:
                    left = self.cfg.faucet_address_cooldown - (now - last)
                    raise Refused(f"This address was paid recently. It can ask again in {wait_text(left)}.", left)
                last = db.execute(f"SELECT MAX(ts) AS ts FROM payouts WHERE client=? AND {COUNTED}", (client,)).fetchone()["ts"]
                if last is not None and now - last < self.cfg.faucet_ip_cooldown:
                    left = self.cfg.faucet_ip_cooldown - (now - last)
                    raise Refused(f"A payout went to your network address recently. Ask again in {wait_text(left)}.", left)
                if self.paid_today(db, now) + self.amount_sat > self.cap_sat:
                    raise Refused("The faucet has given out its limit for the last 24 hours. Try again later.")
                row = db.execute("INSERT INTO payouts(ts, address, client, amount_sat, status) VALUES(?, ?, ?, ?, 'pending')",
                                 (now, address, client, self.amount_sat)).lastrowid
            try:
                txid = self.wallet.call("sendtoaddress", address, f"{self.cfg.faucet_amount:.8f}")
            except RpcError as e:
                self.finish(row, "failed")
                if e.code == -6:
                    raise Refused("The faucet is empty right now.")
                raise Refused("The node's wallet refused the payment. Nothing was sent.")
            except RpcUnavailable:
                self.finish(row, "unknown")
                raise Refused("The node did not answer. If a payment went out it will show under the address shortly.")
            if not isinstance(txid, str) or len(txid) != 64:
                self.finish(row, "unknown")
                raise Refused("The node gave an answer the faucet does not understand.")
            self.finish(row, "sent", txid)
        return address, txid

    def finish(self, row, status, txid=None):
        with self.connect() as db:
            db.execute("UPDATE payouts SET status=?, txid=? WHERE id=?", (status, txid, row))
