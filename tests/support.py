"""What the tests share: the recorded fixtures and stand-ins for the node that answer from them."""

import gzip
import json
import os
import sys
from decimal import Decimal

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqexplorer.rpc import COMPOSITE, RpcError, record_key  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def load(name):
    with gzip.open(os.path.join(FIXTURES, name), "rt") as f:
        return json.load(f, parse_float=Decimal)


class ReorgNode:
    """Answers as the node of tests/record_reorg_fixture.py did at one of its recorded steps"""

    def __init__(self, fixture=None):
        self.fixture = fixture or load("reorg.json.gz")
        self.step = None
        self.calls = []
        self.at("funded")

    def at(self, name):
        self.step = next(step for step in self.fixture["steps"] if step["name"] == name)
        return self

    def call(self, method, *params):
        self.calls.append((method, params))
        if method == "getblockchaininfo":
            return self.step["getblockchaininfo"]
        if method == "getblockhash":
            if not 0 <= params[0] < len(self.step["hashes"]):
                raise RpcError(-8, "Block height out of range")
            return self.step["hashes"][params[0]]
        if method == "getblock":
            return self.fixture["blocks"][params[0]]
        if method == "getrawmempool":
            return list(self.step["getrawmempool"])
        if method == "getrawtransaction":
            if params[0] not in self.fixture["transactions"]:
                raise RpcError(-5, "No such mempool or blockchain transaction")
            return self.fixture["transactions"][params[0]]
        if method == "decodescript":
            return self.fixture["scripts"][params[0]]
        if method == "validateaddress":
            if params[0] not in self.fixture["addresses"]:
                raise RpcError(-1, f"validateaddress {params[0]} was not recorded")
            return self.fixture["addresses"][params[0]]
        raise RpcError(-32601, f"Method not found: {method}")


class ReplayNode:
    """Answers from a tape of recorded (method, params) -> answer, as PQX_RPC_RECORD_DIR wrote them"""

    def __init__(self, tape):
        self.tape = tape
        self.missing = []

    def call(self, method, *params):
        entry = self.tape.get(f"{method}-{record_key(method, params)}")
        if entry is None:
            self.missing.append((method, params))
            raise RpcError(-1, "not on the tape")
        if entry.get("error"):
            raise RpcError(entry["error"].get("code"), entry["error"].get("message"))
        return entry["result"]


__all__ = ["COMPOSITE", "ReorgNode", "ReplayNode", "load"]
