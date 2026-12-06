"""The web layer over the recorded chain: pages, the sub-path, headers, the faucet form."""

import html
import http.client
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.parse

from support import ReorgNode
from test_faucet import FakeWallet, make_config

from pqexplorer.faucet import Faucet
from pqexplorer.indexer import Indexer
from pqexplorer.node import Node
from pqexplorer.web import App, make_server


def fold(body):
    body = re.sub(r"<(script|style|title)\b.*?</\1>", " ", body, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", body)))


class WebCase(unittest.TestCase):
    env = {}
    step = "chain a"

    index = True

    @classmethod
    def make_rpc(cls):
        rpc = ReorgNode().at(cls.step)
        return rpc, rpc.fixture["objects"]

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.rpc, cls.objects = cls.make_rpc()
        cfg = make_config(**cls.env)
        db_path = os.path.join(cls.dir.name, "index.sqlite")
        cls.indexer = Indexer(cls.rpc, db_path)
        cls.indexer.open()
        if cls.index:
            cls.indexer.check_chain()
            while not cls.indexer.step()[1]:
                pass
            cls.indexer.refresh_mempool()
        cls.wallet = FakeWallet()
        node = Node(cls.rpc)
        cls.faucet = Faucet(cfg, node, cls.wallet, os.path.join(cls.dir.name, "faucet.sqlite"))
        cls.app = App(cfg, node, cls.indexer, cls.faucet, db_path)
        cls.server = make_server(cls.app, "127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.app.release_db()
        cls.indexer.close()
        cls.dir.cleanup()

    def fetch(self, path, form=None, headers=None, method=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            body = urllib.parse.urlencode(form) if form is not None else None
            send = dict(headers or {})
            if body is not None:
                send.setdefault("Content-Type", "application/x-www-form-urlencoded")
            connection.request(method or ("POST" if form is not None else "GET"), path, body, send)
            response = connection.getresponse()
            return response.status, response.read().decode(), response.headers
        finally:
            connection.close()

    def page(self, path, expect=200):
        status, body, _ = self.fetch(path)
        self.assertEqual(status, expect, path)
        return fold(body)

    def token(self, path="/faucet", headers=None):
        return re.search(r'name="token" value="([^"]+)"', self.fetch(path, headers=headers)[1]).group(1)


class PagesTest(WebCase):
    def test_every_post_quantum_spend_names_the_key_type_of_its_leaf(self):
        labels = {"shrincs": "SHRINCS", "slhdsa": "SLH-DSA-SHA2-128s", "hybrid": "Hybrid: secp256k1 + SHRINCS", "fallback": "secp256k1",
                  "mldsa": "ML-DSA-44"}
        for kind, txid in self.objects["spends"].items():
            tx = self.rpc.fixture["transactions"][txid]
            base = (tx["weight"] - tx["size"]) // 3
            page = self.page(f"/tx/{txid}")
            for needle in (f"Signed by {labels[kind]}", f"Without witness {base:,} B", f"Witness {tx['size'] - base:,} B",
                           f"Virtual size {tx['vsize']:,}", f"Weight {tx['weight']:,}", f"Witness items ({len(tx['vin'][0]['txinwitness'])})",
                           "Fee 0.01", "Confirmed", "1 post-quantum input", "1 output to a post-quantum address"):
                self.assertIn(needle, page, kind)

    def test_address_pages_for_post_quantum_and_legacy_addresses(self):
        page = self.page(f"/address/{self.objects['onward']}")
        for needle in ("Post-quantum address", "Bech32m, version 2", "Balance 29.95", "Received 29.95", "Sent 0.00", "Transactions 5",
                       "Unspent outputs (5)", "+5.99", "Merkle root"):
            self.assertIn(needle, page)
        page = self.page(f"/address/{self.objects['addresses']['hybrid']}")
        for needle in ("Balance 0.00", "Received 10.00", "Sent 10.00", "-10.00", "+10.00"):
            self.assertIn(needle, page)
        page = self.page(f"/address/{self.objects['legacy']}")
        self.assertIn("Key hash address", page)
        self.assertIn("Balance 20.00", page)
        # in upper case the address is the same address
        self.assertIn("Balance 29.95", self.page(f"/address/{self.objects['onward'].upper()}"))

    def test_block_page(self):
        block = self.rpc.fixture["blocks"][self.objects["spend_block"]]
        page = self.page(f"/block/{block['height']}")
        for needle in (block["hash"], f"Without witnesses {block['strippedsize']:,} B", f"Witnesses {block['size'] - block['strippedsize']:,} B",
                       f"Weight {block['weight']:,}", "Transactions (6)", "post-quantum spend"):
            self.assertIn(needle, page)
        # a chain this short has no coinbase payload yet, and the page shows none
        self.assertNotIn("cbTx", block)
        self.assertNotIn("Coinbase payload", page)
        self.assertEqual(self.page(f"/block/{block['hash']}"), page)
        # this node has no quorums: it reports no ChainLock, and the page does not claim one
        self.assertNotIn("ChainLocked", page)

    def test_lists_and_front_page(self):
        home = self.page("/")
        for needle in ("What am I looking at", "nothing here is scheduled on mainnet", "Latest blocks", "Height 113", "5 post-quantum",
                       "Best ChainLock none", "Post-quantum transactions 10"):
            self.assertIn(needle, home)
        self.assertIn("112", self.page("/blocks"))
        self.assertIn("88", self.page("/blocks?before=89"))
        self.assertNotIn(" 89 ", self.page("/blocks?before=89").split("Finality")[1])
        self.assertIn("post-quantum spend", self.page("/pq"))
        self.assertIn("The node's mempool is empty.", self.page("/mempool"))

    def test_what_does_not_exist(self):
        for path in ("/block/114", "/block/" + "ab" * 32, "/tx/" + "ab" * 32, "/tx/abc", "/address/nonsense", "/address/yNotAnAddressAtAll", "/masternode/" + "ab" * 32,
                     "/nothing", "/block/-1", "/address/" + "a" * 121, "/static/../web.py", "/static/missing.css"):
            self.assertEqual(self.fetch(path)[0], 404, path)
        status, _, headers = self.fetch("/search?q=112")
        self.assertEqual((status, headers["Location"]), (302, "/block/112"))
        status, _, headers = self.fetch("/search?q=" + self.objects["onward"].upper())
        self.assertEqual((status, headers["Location"]), (302, "/address/" + self.objects["onward"]))
        self.assertEqual(self.fetch("/search?q=%3Cscript%3Ealert(1)%3C/script%3E")[0], 404)

    def test_nothing_a_visitor_sends_is_echoed_as_markup(self):
        status, body, _ = self.fetch("/search?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E")
        self.assertEqual(status, 404)
        self.assertNotIn("<img", body)
        self.assertIn("&lt;img", body)
        status, body, _ = self.fetch("/faucet", {"address": '"><script>alert(1)</script>', "token": self.token()})
        self.assertEqual(status, 400)
        self.assertNotIn("<script>alert", body)

    def test_headers_and_assets(self):
        status, body, headers = self.fetch("/")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")
        # the page loads nothing from anywhere else, and has no inline script or style
        self.assertEqual(re.findall(r'(?:src|href)="(?:https?:)?//[^"]*"', body), [])
        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", body), [])
        self.assertNotIn("style=", body)
        self.assertNotIn("<style", body)
        for asset in re.findall(r'(?:src|href)="(/static/[^"]+)"', body):
            status, _, asset_headers = self.fetch(asset)
            self.assertEqual(status, 200, asset)
            self.assertIn("immutable", asset_headers["Cache-Control"])
        status, _, headers = self.fetch("/", method="HEAD")
        self.assertEqual(status, 200)

    def test_health(self):
        status, body, headers = self.fetch("/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"status": "ok", "version": json.loads(body)["version"], "node_reachable": True, "node_height": 113,
                                            "indexed_height": 113, "synced": True})
        self.indexer.state.set(node_ok=False, error="no answer from the node")
        try:
            status, body, _ = self.fetch("/health")
            self.assertEqual((status, json.loads(body)["status"], json.loads(body)["synced"]), (503, "degraded", False))
            self.assertIn("cannot reach its node", self.page("/"))
        finally:
            self.indexer.state.set(node_ok=True, error="")


class FaucetFormTest(WebCase):
    env = {"PQX_PROXY_HOPS": "1"}

    def post(self, address, ip, token=None, **headers):
        headers["X-Forwarded-For"] = ip
        if token is None:
            token = self.token(headers={"X-Forwarded-For": ip})
        return self.fetch("/faucet", {"address": address, "token": token}, headers)

    def test_form_flow_and_limits(self):
        address = self.objects["onward"]
        paid = len(self.wallet.sent())
        page = self.page("/faucet")
        for needle in ("Devnet coins have no value", "Each request 1.00", "Faucet balance 500.00", "once every hour", "once every 10 min"):
            self.assertIn(needle, page)
        status, body, _ = self.post(address, "198.51.100.1", token="")
        self.assertEqual(status, 400)
        self.assertIn("expired", fold(body))
        self.assertIn(f'value="{address}"', body)  # what was typed is still in the field
        self.assertEqual(self.post(address, "198.51.100.1", token="1.deadbeef")[0], 400)
        self.assertEqual(self.post(address, "198.51.100.1", token="².ab")[0], 400)
        self.assertEqual(self.post(address, "198.51.100.1", token=self.app.form_token("198.51.100.1", now=0))[0], 400)
        # a token is good for the network address it was given to, and no other
        self.assertEqual(self.post(address, "198.51.100.1", token=self.token(headers={"X-Forwarded-For": "203.0.113.200"}))[0], 400)
        self.assertEqual(self.post(address, "198.51.100.1", **{"Sec-Fetch-Site": "cross-site"})[0], 400)
        self.assertEqual(len(self.wallet.sent()), paid)

        status, _, headers = self.post(address.upper(), "198.51.100.1")
        self.assertEqual(status, 303)
        self.assertRegex(headers["Location"], r"^/faucet\?sent=[0-9a-f]{64}$")
        self.assertEqual(self.wallet.sent()[paid:], [(address, "1.00000000")])
        self.assertIn("Sent.", self.page(headers["Location"]))
        self.assertNotIn("Sent.", self.page("/faucet?sent=%3Cb%3E"))

        status, body, headers = self.post(address, "198.51.100.2")
        self.assertEqual(status, 429)
        self.assertIn(int(headers["Retry-After"]), (3599, 3600))  # a second may pass between the payment and this request
        self.assertIn("paid recently", fold(body))
        # the limit is by the address the proxy reports, and a visitor's own header in front of it changes nothing
        status, body, _ = self.post(self.objects["legacy"], "10.9.9.9, 198.51.100.1")
        self.assertEqual(status, 429)
        self.assertIn("network address", fold(body))
        self.assertEqual(len(self.wallet.sent()), paid + 1)

    def test_a_proxy_that_adds_a_header_line_of_its_own(self):
        """The visitor sends a line, the proxy adds one below it: the proxy's counts"""
        paid = len(self.wallet.sent())

        def ask(address, spoofed, real):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
            try:
                results = []
                for form in (None, {"address": address}):
                    connection.putrequest("POST" if form else "GET", "/faucet")
                    connection.putheader("X-Forwarded-For", spoofed)
                    connection.putheader("X-Forwarded-For", real)
                    body = urllib.parse.urlencode(dict(form, token=results[0])).encode() if form else b""
                    if form:
                        connection.putheader("Content-Type", "application/x-www-form-urlencoded")
                    connection.putheader("Content-Length", str(len(body)))
                    connection.endheaders(body)
                    response = connection.getresponse()
                    text = response.read().decode()
                    results.append(re.search(r'name="token" value="([^"]+)"', text).group(1) if not form else response.status)
                return results[1]
            finally:
                connection.close()
        self.assertEqual(ask(self.objects["addresses"]["shrincs"], "10.1.1.1", "198.51.100.77"), 303)
        self.assertEqual(ask(self.objects["addresses"]["slhdsa"], "10.2.2.2", "198.51.100.77"), 429)
        self.assertEqual(len(self.wallet.sent()), paid + 1)

    def test_requests_that_are_not_the_form(self):
        before = len(self.wallet.sent())
        self.assertEqual(self.fetch("/faucet", {"address": "x" * 5000, "token": "t"})[0], 413)
        self.assertEqual(self.fetch("/faucet", method="POST", headers={"Content-Type": "application/json", "Content-Length": "0"})[0], 413)
        self.assertEqual(self.fetch("/blocks", {"a": "b"})[0], 404)
        for length in ("-1", "-999999", "abc", ""):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            try:
                connection.putrequest("POST", "/faucet")
                connection.putheader("Content-Type", "application/x-www-form-urlencoded")
                connection.putheader("Content-Length", length)
                connection.endheaders()
                self.assertIn(connection.getresponse().status, (411, 413), length)
            finally:
                connection.close()
        self.assertEqual(len(self.wallet.sent()), before)


class SubPathTest(WebCase):
    env = {"PQX_BASE_PATH": "/pq-devnet/"}

    def test_links_and_assets_carry_the_sub_path(self):
        status, body, _ = self.fetch("/pq-devnet/")
        self.assertEqual(status, 200)
        links = re.findall(r'(?:href|src|action)="([^"#]+)"', body)
        self.assertTrue(links)
        self.assertEqual([link for link in links if not link.startswith("/pq-devnet/")], [])
        for asset in (link for link in links if "/static/" in link):
            self.assertEqual(self.fetch(asset)[0], 200, asset)
        # behind a proxy that removes the prefix the same pages answer
        self.assertEqual(self.fetch("/blocks")[0], 200)
        self.assertEqual(self.fetch("/pq-devnet/blocks")[0], 200)
        status, _, headers = self.fetch("/pq-devnet/search?q=112")
        self.assertEqual(headers["Location"], "/pq-devnet/block/112")
        self.assertEqual(self.fetch("/pq-devnet/health")[0], 200)
        status, _, headers = self.fetch("/pq-devnet/faucet", {"address": self.objects["onward"], "token": self.token("/pq-devnet/faucet")})
        self.assertEqual(status, 303)
        self.assertTrue(headers["Location"].startswith("/pq-devnet/faucet?sent="))


class NoFaucetTest(WebCase):
    env = {"PQX_FAUCET_RPC_URL": ""}

    def test_without_a_faucet_there_is_no_faucet(self):
        self.assertFalse(self.app.cfg.faucet_enabled)
        self.assertEqual(self.fetch("/faucet")[0], 404)
        self.assertEqual(self.fetch("/faucet", {"address": self.objects["onward"], "token": "x"})[0], 404)
        self.assertNotIn("Faucet", self.page("/"))


class MempoolTest(WebCase):
    step = "chain b, spends back in the mempool"

    def test_unconfirmed_spends(self):
        page = self.page("/mempool")
        self.assertIn("5 transactions", page)
        self.assertIn("witness", page)
        txid = self.objects["spends"]["mldsa"]
        page = self.page(f"/tx/{txid}")
        for needle in ("In the mempool", "not in a block yet", "Signed by ML-DSA-44", "Fee 0.01"):
            self.assertIn(needle, page)
        page = self.page(f"/address/{self.objects['addresses']['mldsa']}")
        for needle in ("Balance 10.00", "-10.00 tDASH unconfirmed", "In the mempool"):
            self.assertIn(needle, page)
        self.assertIn("+29.95 tDASH unconfirmed", self.page(f"/address/{self.objects['onward']}"))


if __name__ == "__main__":
    unittest.main()
