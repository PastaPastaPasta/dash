"""The faucet's limits, and that nothing a visitor sends can make it pay more or call anything else."""

import os
import tempfile
import threading
import time
import unittest
from decimal import Decimal

from support import load

from pqexplorer import config
from pqexplorer.faucet import Faucet, Refused, client_key
from pqexplorer.rpc import FAUCET_METHODS, FAUCET_PQ_METHODS, Rpc, RpcError, RpcUnavailable

PQ = "dsrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sc02u38"
LEGACY = "yPnABjbrsnTDYrFBFfCEjVBuh9dxQD7EbZ"
OTHER = "yQvBSgY7T1pjyzbjLAZ453wpz3e7stmiXq"
TXID = "ab" * 32


class FakeNode:
    """validateaddress as the node answers it: valid for what is listed, in the node's own spelling"""

    def __init__(self, valid=(PQ, LEGACY, OTHER)):
        self.valid = {a.lower(): a for a in valid}
        self.asked = []
        self.down = False

    def address(self, text):
        self.asked.append(text)
        if self.down:
            return None
        known = self.valid.get(text.lower()) if text.lower().startswith("dsrt1") else (text if text in self.valid.values() else None)
        if known is None:
            return {"isvalid": False, "error": "Invalid checksum or length of Base58 address (P2PKH or P2SH)"}
        return {"isvalid": True, "address": known}


class FakeWallet:
    def __init__(self):
        self.calls = []
        self.fail = None
        self.fail_on = {}
        self.answers = {}
        self.unspent = []
        self.info = {"active": True, "stateful_allowed": False}

    def call(self, method, *params):
        self.calls.append((method, params))
        if self.fail is not None:
            raise self.fail
        if method in self.fail_on:
            raise self.fail_on[method]
        if method in self.answers:
            return self.answers[method]
        if method == "sendtoaddress":
            return TXID
        if method == "getbalances":
            return {"mine": {"trusted": Decimal("500")}}
        if method == "pqgetwalletinfo":
            return self.info
        if method == "listunspent":
            return self.unspent
        if method == "createrawtransaction":
            return "raw"
        if method == "signrawtransactionwithwallet":
            return {"hex": "signed", "complete": True}
        if method == "sendrawtransaction":
            return "cd" * 32
        raise AssertionError(method)

    def sent(self):
        return [params for method, params in self.calls if method == "sendtoaddress"]


class Clock:
    def __init__(self):
        self.now = 1_800_000_000

    def __call__(self):
        return self.now


def make_config(**env):
    base = {"PQX_RPC_URL": "http://node:1", "PQX_FAUCET_RPC_URL": "http://node:1", "PQX_FAUCET_WALLET": "faucet",
            "PQX_FAUCET_AMOUNT": "1", "PQX_FAUCET_ADDRESS_COOLDOWN": "3600", "PQX_FAUCET_IP_COOLDOWN": "600",
            "PQX_FAUCET_DAILY_CAP": "50"}
    base.update(env)
    return config.load(base)


class FaucetCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.node, self.wallet, self.pq_wallet, self.clock = FakeNode(), FakeWallet(), FakeWallet(), Clock()
        self.faucet = self.make()

    def tearDown(self):
        self.dir.cleanup()

    def make(self, pq=False, **env):
        return Faucet(make_config(**env), self.node, self.wallet, os.path.join(self.dir.name, "faucet.sqlite"), clock=self.clock,
                      pq_wallet_rpc=self.pq_wallet if pq else None)

    def refused(self, address, ip, faucet=None):
        with self.assertRaises(Refused) as caught:
            (faucet or self.faucet).request(address, ip)
        return caught.exception


class FaucetTest(FaucetCase):
    def test_pays_the_configured_amount_to_a_post_quantum_and_a_legacy_address(self):
        self.assertEqual(self.faucet.request(PQ, "198.51.100.1"), (PQ, TXID))
        self.assertEqual(self.faucet.request(LEGACY, "198.51.100.2"), (LEGACY, TXID))
        self.assertEqual(self.wallet.sent(), [(PQ, "1.00000000"), (LEGACY, "1.00000000")])

    def test_the_address_goes_to_the_wallet_in_the_nodes_spelling(self):
        self.faucet.request("  " + PQ.upper() + "\n", "198.51.100.1")
        self.assertEqual(self.wallet.sent(), [(PQ, "1.00000000")])
        # and the same address in another spelling is the same address to the limit
        self.assertIn("paid recently", self.refused(PQ, "198.51.100.9").message)

    def test_one_address_once_per_cooldown(self):
        self.faucet.request(PQ, "198.51.100.1")
        again = self.refused(PQ, "198.51.100.2")
        self.assertEqual(again.retry_after, 3600)
        self.clock.now += 3599
        self.assertEqual(self.refused(PQ, "198.51.100.3").retry_after, 1)
        self.clock.now += 1
        self.faucet.request(PQ, "198.51.100.4")
        self.assertEqual(len(self.wallet.sent()), 2)

    def test_one_network_address_once_per_cooldown(self):
        self.faucet.request(PQ, "198.51.100.1")
        self.assertEqual(self.refused(LEGACY, "198.51.100.1").retry_after, 600)
        self.clock.now += 600
        self.faucet.request(LEGACY, "198.51.100.1")
        self.assertEqual(len(self.wallet.sent()), 2)

    def test_an_ipv6_network_counts_as_one_address(self):
        self.assertEqual(client_key("2001:db8:1:2:aaaa::1"), client_key("2001:db8:1:2:bbbb::2"))
        self.assertNotEqual(client_key("2001:db8:1:2::1"), client_key("2001:db8:1:3::1"))
        self.assertEqual(client_key("::ffff:198.51.100.7"), "198.51.100.7")
        self.assertEqual(client_key("not an address"), "unknown")
        self.faucet.request(PQ, "2001:db8:1:2:aaaa::1")
        self.assertIn("network address", self.refused(LEGACY, "2001:db8:1:2:bbbb::2").message)

    def test_daily_cap(self):
        addresses = [f"y{n:033d}" for n in range(7)]
        self.node.valid.update({a.lower(): a for a in addresses})
        faucet = self.make(PQX_FAUCET_DAILY_CAP="5")
        for n in range(5):
            faucet.request(addresses[n], f"198.51.100.{n}")
        self.assertIn("limit for the last 24 hours", self.refused(addresses[5], "198.51.100.50", faucet).message)
        self.assertEqual(faucet.status()["left_today_sat"], 0)
        self.clock.now += 24 * 3600 + 1
        faucet.request(addresses[5], "198.51.100.50")
        self.assertEqual(len(self.wallet.sent()), 6)
        self.assertTrue(all(params[1] == "1.00000000" for params in self.wallet.sent()))

    def test_what_is_not_an_address_never_reaches_the_node_or_the_wallet(self):
        for text in ("", "   ", "a b", PQ + '", 1000', PQ + "\n1000", "addr'; DROP", "x" * 121, "ünïcode", '["' + PQ + '"]', "-rpcwallet=x",
                     "../../wallet", PQ + "%00", "１２３"):
            self.refused(text, "198.51.100.1")
        self.assertEqual(self.node.asked, [])
        self.assertEqual(self.wallet.calls, [])

    def test_an_address_the_node_refuses_is_not_paid(self):
        message = self.refused("yNotAnAddress", "198.51.100.1").message
        self.assertIn("Invalid checksum", message)
        self.node.valid["platform"] = "platform"
        self.node.address = lambda text: {"isvalid": True, "isplatform": True, "address": text}
        self.assertIn("Platform", self.refused("tdash1krma5z3ttj75la4m93xcndna9ullamq9y5fzq2j7", "198.51.100.1").message)
        self.node.address = lambda text: {"isvalid": True, "address": PQ + " 99"}
        self.assertIn("usable", self.refused(PQ, "198.51.100.1").message)
        self.node.address = lambda text: None
        self.assertIn("not answering", self.refused(PQ, "198.51.100.1").message)
        self.assertEqual(self.wallet.calls, [])

    def test_a_payment_that_failed_does_not_count_and_one_of_unknown_outcome_does(self):
        self.wallet.fail = RpcError(-6, "Insufficient funds")
        self.assertIn("empty", self.refused(PQ, "198.51.100.1").message)
        self.wallet.fail = RpcError(-4, "wallet error")
        self.assertIn("Nothing was sent", self.refused(PQ, "198.51.100.1").message)
        self.wallet.fail = None
        self.faucet.request(PQ, "198.51.100.1")

        self.wallet.fail = RpcUnavailable("timeout")
        self.refused(LEGACY, "198.51.100.2")
        self.wallet.fail = None
        # whether that payment went out is not known: the address and the visitor wait as if it had
        self.assertIn("paid recently", self.refused(LEGACY, "198.51.100.3").message)
        self.assertIn("network address", self.refused(OTHER, "198.51.100.2").message)
        self.assertEqual(self.faucet.status()["paid_today_sat"], 2 * 100_000_000)

    def test_an_answer_that_makes_no_sense_counts_as_a_payment(self):
        for answer in (None, 17, "short", {"txid": TXID}):
            self.wallet.answers["sendtoaddress"] = answer
            self.clock.now += 4000
            before = self.faucet.status()["paid_today_sat"]
            self.refused(PQ, "198.51.100.1")
            self.assertEqual(self.faucet.status()["paid_today_sat"], before + 100_000_000, answer)
        self.wallet.answers.clear()
        self.wallet.fail = AttributeError("'NoneType' object has no attribute 'get'")
        self.clock.now += 4000
        self.assertIn("did not answer", self.refused(PQ, "198.51.100.1").message)
        self.wallet.fail = None
        self.assertIn("paid recently", self.refused(PQ, "198.51.100.2").message)

    def test_concurrent_requests_for_one_address_pay_once(self):
        results = []

        def ask(n):
            try:
                results.append(self.faucet.request(PQ, f"198.51.100.{n}"))
            except Refused as e:
                results.append(e)
        threads = [threading.Thread(target=ask, args=(n,)) for n in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(self.wallet.sent()), 1)
        self.assertEqual(sum(isinstance(r, Refused) for r in results), 11)

    def test_limits_outlive_a_restart(self):
        self.faucet.request(PQ, "198.51.100.1")
        again = self.make()
        self.assertIn("paid recently", self.refused(PQ, "198.51.100.2", again).message)

    def test_the_rpc_client_calls_nothing_but_its_list(self):
        wallet = Rpc("http://127.0.0.1:1", "u", "p", FAUCET_METHODS, wallet="faucet")
        for method, params in (("sendmany", ("", {PQ: 1})), ("dumpprivkey", (LEGACY,)), ("stop", ()), ("walletpassphrase", ("x", 1)),
                               ("pqsetstateful", (True,)), ("protx", ("list",))):
            with self.assertRaises(PermissionError):
                wallet.call(method, *params)
        self.assertNotIn("pqsetstateful", FAUCET_PQ_METHODS)

    def test_configuration_is_checked(self):
        for env in ({"PQX_FAUCET_AMOUNT": "0"}, {"PQX_FAUCET_AMOUNT": "-1"}, {"PQX_FAUCET_AMOUNT": "1e3x"}, {"PQX_FAUCET_AMOUNT": "0.000000001"},
                    {"PQX_FAUCET_AMOUNT": "Infinity"}, {"PQX_FAUCET_AMOUNT": "NaN"}, {"PQX_FAUCET_DAILY_CAP": "1e30"}, {"PQX_FAUCET_PQ_FEE": "sNaN"},
                    {"PQX_FAUCET_DAILY_CAP": "0.5"}, {"PQX_FAUCET_WALLET": ""}, {"PQX_FAUCET_ADDRESS_COOLDOWN": "-5"},
                    {"PQX_FAUCET_PQ_WALLET": "faucet"}):
            with self.assertRaises(config.ConfigError, msg=env):
                make_config(**env)
        self.assertFalse(config.load({"PQX_RPC_URL": "http://node:1"}).faucet_enabled)


class PostQuantumSpendTest(FaucetCase):
    """The switch that pays from a post-quantum output of a second wallet"""

    COIN_OUT = {"txid": "ef" * 32, "vout": 1, "address": "dsrt1zfaucet", "scriptPubKey": "5220" + "11" * 32, "amount": Decimal("5"),
                "spendable": True, "safe": True}

    def setUp(self):
        super().setUp()
        self.faucet = self.make(pq=True)
        self.pq_wallet.unspent = [dict(self.COIN_OUT)]

    def test_off_by_default(self):
        self.assertEqual(make_config().faucet_pq_wallet, "")
        self.make().request(PQ, "198.51.100.1")
        self.assertEqual(self.pq_wallet.calls, [])

    def test_pays_from_one_post_quantum_output_with_the_change_back_to_it(self):
        self.assertEqual(self.faucet.request(PQ, "198.51.100.1"), (PQ, "cd" * 32))
        self.assertEqual(self.wallet.sent(), [])
        created = next(params for method, params in self.pq_wallet.calls if method == "createrawtransaction")
        self.assertEqual(created, ([{"txid": "ef" * 32, "vout": 1}], [{PQ: "1.00000000"}, {"dsrt1zfaucet": "3.99900000"}]))
        self.assertEqual([m for m, _ in self.pq_wallet.calls],
                         ["pqgetwalletinfo", "listunspent", "createrawtransaction", "signrawtransactionwithwallet", "sendrawtransaction"])

    def test_never_with_a_wallet_that_may_sign_with_a_state(self):
        for info in ({"active": True, "stateful_allowed": True}, {"active": True}, {"active": False, "stateful_allowed": False}):
            self.pq_wallet.info = info
            self.pq_wallet.calls.clear()
            self.wallet.calls.clear()
            self.clock.now += 4000
            self.faucet.request(PQ, "198.51.100.1")
            self.assertEqual([m for m, _ in self.pq_wallet.calls], ["pqgetwalletinfo"], info)
            self.assertEqual(self.wallet.sent(), [(PQ, "1.00000000")])

    def test_falls_back_to_ordinary_coins(self):
        cases = {
            "no post-quantum output": [dict(self.COIN_OUT, scriptPubKey="76a914" + "11" * 20 + "88ac")],
            "output too small": [dict(self.COIN_OUT, amount=Decimal("1.0005"))],
            "not spendable": [dict(self.COIN_OUT, spendable=False)],
            "the visitor asks for the faucet's own address": [dict(self.COIN_OUT, address=PQ)],
            "nothing": [],
        }
        for n, (name, unspent) in enumerate(cases.items()):
            self.pq_wallet.unspent = unspent
            self.wallet.calls.clear()
            self.clock.now += 4000
            self.faucet.request(PQ, "198.51.100.1")
            self.assertEqual(self.wallet.sent(), [(PQ, "1.00000000")], name)
            self.assertNotIn("sendrawtransaction", [m for m, _ in self.pq_wallet.calls], name)

    def test_never_more_than_the_amount_and_the_fee(self):
        # change too small to be an output would go to the fee: such an output is not used
        for amount in ("1.00100001", "1.00105", "1.00109999"):
            self.pq_wallet.unspent = [dict(self.COIN_OUT, amount=Decimal(amount))]
            self.wallet.calls.clear()
            self.clock.now += 4000
            self.faucet.request(PQ, "198.51.100.1")
            self.assertEqual(self.wallet.sent(), [(PQ, "1.00000000")], amount)
            self.assertNotIn("createrawtransaction", [m for m, _ in self.pq_wallet.calls], amount)
        # one that pays the amount and the fee exactly is, without change
        self.pq_wallet.unspent = [dict(self.COIN_OUT, amount=Decimal("1.001"))]
        self.clock.now += 4000
        self.faucet.request(PQ, "198.51.100.1")
        created = [params for method, params in self.pq_wallet.calls if method == "createrawtransaction"]
        self.assertEqual(created, [([{"txid": "ef" * 32, "vout": 1}], [{PQ: "1.00000000"}])])
        # and the smallest change that is an output
        self.pq_wallet.unspent = [dict(self.COIN_OUT, amount=Decimal("1.0011"))]
        self.pq_wallet.calls.clear()
        self.clock.now += 4000
        self.faucet.request(PQ, "198.51.100.1")
        created = next(params for method, params in self.pq_wallet.calls if method == "createrawtransaction")
        self.assertEqual(created[1], [{PQ: "1.00000000"}, {"dsrt1zfaucet": "0.00010000"}])

    def test_one_request_is_never_paid_by_both_wallets(self):
        # the node's verdict on a transaction it has not seen: nothing went out, the ordinary wallet pays
        self.pq_wallet.fail_on["sendrawtransaction"] = RpcError(-26, "min relay fee not met")
        self.faucet.request(PQ, "198.51.100.1")
        self.assertEqual(self.wallet.sent(), [(PQ, "1.00000000")])
        # no answer, an answer that the transaction is known already, or any other: it may be out, and nobody pays again
        for n, failure in enumerate((RpcUnavailable("timed out"), RpcError(-27, "Transaction already in block chain"),
                                     RpcError(-1, "something else"), AttributeError("no answer to read"))):
            self.pq_wallet.fail_on["sendrawtransaction"] = failure
            self.wallet.calls.clear()
            self.clock.now += 4000
            before = self.faucet.status()["paid_today_sat"]
            self.assertIn("did not answer", self.refused(PQ, f"198.51.100.{n}").message)
            self.assertEqual(self.wallet.sent(), [], failure)
            self.assertEqual(self.faucet.status()["paid_today_sat"], before + 100_000_000)
            self.assertIn("paid recently", self.refused(PQ, "198.51.100.99").message)

    def test_answers_that_make_no_sense_before_anything_is_sent_fall_back(self):
        for method, answer in (("pqgetwalletinfo", None), ("pqgetwalletinfo", "x"), ("listunspent", {"a": 1}), ("listunspent", [None]),
                               ("listunspent", [dict(self.COIN_OUT, amount="x")]), ("listunspent", [dict(self.COIN_OUT, address=None)]),
                               ("signrawtransactionwithwallet", None), ("signrawtransactionwithwallet", {"complete": True}),
                               ("signrawtransactionwithwallet", {"complete": "yes", "hex": "signed"}),
                               ("signrawtransactionwithwallet", {"complete": False, "hex": "signed"})):
            self.pq_wallet.answers = {method: answer}
            self.pq_wallet.calls.clear()
            self.wallet.calls.clear()
            self.clock.now += 4000
            self.faucet.request(PQ, "198.51.100.1")
            self.assertEqual(self.wallet.sent(), [(PQ, "1.00000000")], (method, answer))
            self.assertNotIn("sendrawtransaction", [m for m, _ in self.pq_wallet.calls], (method, answer))


class SlowNode:
    """An HTTP server that takes its time over every request and counts them"""

    def __init__(self, delay):
        import http.server
        outer = self
        self.requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append(body)
                time.sleep(delay)
                answer = b'{"result":"' + (b"ab" * 32) + b'","error":null,"id":0}'
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(answer)))
                    self.end_headers()
                    self.wfile.write(answer)
                except OSError:
                    pass

            def log_message(self, *args):
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class RpcOnceTest(unittest.TestCase):
    def test_a_payment_is_sent_once_whatever_happens_to_the_answer(self):
        slow = SlowNode(1.0)
        try:
            wallet = Rpc(slow.url, "u", "p", FAUCET_METHODS, wallet="faucet", timeout=0.3)
            with self.assertRaises(RpcUnavailable):
                wallet.call("sendtoaddress", PQ, "1.00000000")
            time.sleep(1.2)
            self.assertEqual(len(slow.requests), 1)
            # the explorer's reads are asked again: nothing changes by them
            reader = Rpc(slow.url, "u", "p", ("getblockcount",), timeout=0.3, retry=True)
            with self.assertRaises(RpcUnavailable):
                reader.call("getblockcount")
            time.sleep(1.2)
            self.assertEqual(len(slow.requests), 3)
        finally:
            slow.close()

    def test_a_payment_that_is_answered_in_time(self):
        fast = SlowNode(0)
        try:
            wallet = Rpc(fast.url, "u", "p", FAUCET_METHODS, wallet="faucet")
            self.assertEqual(wallet.call("sendtoaddress", PQ, "1.00000000"), "ab" * 32)
            self.assertEqual(wallet.call("sendtoaddress", LEGACY, "1.00000000"), "ab" * 32)
            self.assertEqual(len(fast.requests), 2)
        finally:
            fast.close()


class FixtureAddressTest(unittest.TestCase):
    def test_the_recorded_addresses_are_what_the_tests_assume(self):
        fixture = load("reorg.json.gz")
        answer = fixture["addresses"][fixture["objects"]["onward"]]
        self.assertEqual((answer["isvalid"], answer["ispostquantum"], answer["witness_version"]), (True, True, 2))
        self.assertEqual(answer["address"], fixture["objects"]["onward"])


if __name__ == "__main__":
    unittest.main()
