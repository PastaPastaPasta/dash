"""JSON-RPC to dashd, restricted to a fixed list of methods."""

import base64
import hashlib
import http.client
import json
import os
import threading
import time
from decimal import Decimal
from urllib.parse import urlsplit

# Methods whose first parameter names a sub-command. dashd's -rpcwhitelist takes these as the
# method and the sub-command written together ("protxlist").
COMPOSITE = frozenset({"protx", "quorum", "pqcl", "masternode"})

# Everything the explorer asks the node. Nothing here changes the node, its wallet or its chain.
EXPLORER_METHODS = (
    "getblockchaininfo",
    "getblockhash",
    "getblock",
    "getrawtransaction",
    "getrawmempool",
    "getbestchainlock",
    "getdeploymentinfo",
    "getpqinfo",
    "validateaddress",
    "decodescript",
    "protx list",
    "protx info",
    "protx pq_status",
    "quorum listextended",
    "masternode count",
    "pqcl status",
    "pqcl getcert",
)

# Everything the faucet asks its wallet.
FAUCET_METHODS = ("sendtoaddress", "getbalances")

# What it asks a second wallet when it is set to pay from post-quantum outputs (off by default).
FAUCET_PQ_METHODS = ("getbalances", "pqgetwalletinfo", "listunspent", "createrawtransaction", "signrawtransactionwithwallet",
                     "sendrawtransaction")


def whitelist(methods):
    """The value for dashd's -rpcwhitelist=<user>:<value>"""
    return ",".join(m.replace(" ", "") for m in methods)


class RpcError(Exception):
    """The node answered with an error"""

    def __init__(self, code, message):
        super().__init__(f"{message} ({code})")
        self.code = code
        self.message = message


class RpcUnavailable(Exception):
    """The node did not answer"""


class Rpc:
    def __init__(self, url, user, password, methods, *, wallet=None, timeout=30, record_dir=None, retry=False):
        """A call is sent one time, on a connection of its own, and never again whatever happens to it:
        a payment that timed out may have been made. `retry` is for a client that only reads: it keeps
        its connection and asks once more after a failure."""
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname:
            raise ValueError("RPC URL must be http://host:port")
        self.host = parts.hostname
        self.port = parts.port or 9998
        self.path = "/" if wallet is None else "/wallet/" + wallet
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.methods = frozenset(methods)
        self.timeout = timeout
        self.record_dir = record_dir
        self.once = not retry
        self.local = threading.local()

    def allowed(self, method, params):
        if method in COMPOSITE:
            return bool(params) and isinstance(params[0], str) and f"{method} {params[0]}" in self.methods
        return method in self.methods

    def call(self, method, *params):
        if not self.allowed(method, params):
            raise PermissionError(f"RPC method not in this client's list: {method}")
        body = json.dumps({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)})
        answer = self.post(body)
        if self.record_dir:
            record(self.record_dir, method, params, answer)
        if answer.get("error"):
            raise RpcError(answer["error"].get("code"), answer["error"].get("message"))
        return answer["result"]

    def post(self, body):
        last = None
        for attempt in range(1 if self.once else 2):
            connection = None if self.once else getattr(self.local, "connection", None)
            if connection is None:
                connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
                if not self.once:
                    self.local.connection = connection
            try:
                connection.request("POST", self.path, body, {"Authorization": self.auth, "Content-Type": "application/json"})
                response = connection.getresponse()
                raw = response.read()
            except (OSError, http.client.HTTPException) as e:
                connection.close()
                self.local.connection = None
                last = e
                continue
            finally:
                if self.once:
                    connection.close()
            if response.status in (401, 403):
                raise RpcUnavailable(f"the node refused the request (HTTP {response.status})")
            try:
                return json.loads(raw, parse_float=Decimal)
            except ValueError:
                raise RpcUnavailable(f"the node answered HTTP {response.status} without JSON")
        raise RpcUnavailable(f"no answer from the node: {last}")


def record_key(method, params):
    return hashlib.sha256(json.dumps([method, list(params)], sort_keys=True).encode()).hexdigest()[:20]


def record(directory, method, params, answer):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, f"{method}-{record_key(method, params)}.json")
    tmp = f"{path}.{threading.get_ident()}.tmp"
    with open(tmp, "w") as f:
        json.dump({"method": method, "params": list(params), "answer": answer}, f, default=float)
    os.replace(tmp, path)


class TtlCache:
    """Answers that many page views share, kept for a few seconds"""

    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}

    def get(self, key, ttl, make, miss_ttl=None):
        """`miss_ttl` is how long an answer of None is kept, if not as long as any other"""
        now = time.monotonic()
        with self.lock:
            hit = self.entries.get(key)
            if hit and hit[0] > now:
                return hit[1]
        value = make()
        with self.lock:
            if len(self.entries) > 4096:
                self.entries = {k: v for k, v in self.entries.items() if v[0] > now}
            self.entries[key] = (now + (miss_ttl if value is None and miss_ttl is not None else ttl), value)
        return value
