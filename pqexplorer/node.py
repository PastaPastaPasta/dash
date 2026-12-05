"""What the pages ask the node, with short caches so that a busy page does not mean a busy node."""

from .rpc import RpcError, RpcUnavailable, TtlCache

FOREVER = 365 * 24 * 3600


class Node:
    def __init__(self, rpc):
        self.rpc = rpc
        self.cache = TtlCache()

    def ask(self, method, *params):
        """The answer, or None if the node has no such answer (a node without the feature, or not reachable)"""
        try:
            return self.rpc.call(method, *params)
        except (RpcError, RpcUnavailable):
            return None

    def cached(self, ttl, method, *params):
        return self.cache.get((method, params), ttl, lambda: self.ask(method, *params))

    def best_chainlock(self):
        return self.cached(2, "getbestchainlock")

    def deployments(self):
        return self.cached(5, "getdeploymentinfo")

    def pqinfo(self):
        return self.cached(5, "getpqinfo")

    def masternodes(self):
        return self.cached(5, "protx", "list", "registered", True) or []

    def masternode(self, pro_tx_hash):
        return self.cached(5, "protx", "info", pro_tx_hash)

    def masternode_count(self):
        return self.cached(5, "masternode", "count")

    def pq_status(self):
        return self.cached(5, "protx", "pq_status")

    def quorums(self):
        return self.cached(5, "quorum", "listextended")

    def quorum(self, llmq_type, quorum_hash):
        return self.cached(30, "quorum", "info", llmq_type, quorum_hash)

    def pqcl_status(self):
        return self.cached(3, "pqcl", "status")

    def certificate(self, height):
        """The ChainLock certificate the node holds for a height, without its bytes, or None"""
        def make():
            cert = self.ask("pqcl", "getcert", height)
            if cert is not None:
                cert = {k: v for k, v in cert.items() if k != "hex"}
            return cert
        return self.cache.get(("cert", height), 60, make, miss_ttl=5)

    def block(self, block_hash):
        """The block with the ids of its transactions; its confirmations and `chainlock` change, so it is kept briefly"""
        return self.cached(2, "getblock", block_hash, 1)

    def transaction(self, txid, block_hash=None):
        if block_hash is None:
            return self.cached(2, "getrawtransaction", txid, True)
        return self.cached(2, "getrawtransaction", txid, True, block_hash)

    def script(self, script_hex):
        return self.cached(FOREVER, "decodescript", script_hex)

    def address(self, address):
        return self.cached(60, "validateaddress", address)
