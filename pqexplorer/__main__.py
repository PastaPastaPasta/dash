"""python -m pqexplorer: the indexer thread and the web server, in one process."""

import hashlib
import hmac
import logging
import os
import secrets
import signal
import sys
import threading

from . import config
from .faucet import Faucet
from .indexer import Indexer
from .node import Node
from .rpc import EXPLORER_METHODS, FAUCET_METHODS, FAUCET_PQ_METHODS, Rpc, whitelist
from .web import App, make_server


def password_file(path):
    """The password in the file, made (readable by its owner only) if there is none yet"""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    except FileExistsError:
        with open(path) as f:
            return f.read().strip()
    password = secrets.token_urlsafe(32)
    with os.fdopen(fd, "w") as f:
        f.write(password + "\n")
    return password


def node_config(directory, pq=False):
    """Writes the passwords of the two RPC users into `directory` (keeps those already there) and prints the
    lines for the node's dash.conf: each user may call only the methods it needs, every other user keeps all"""
    faucet_methods = sorted(set(FAUCET_METHODS) | set(FAUCET_PQ_METHODS)) if pq else FAUCET_METHODS
    print("# pq-explorer: two RPC users, each limited to the methods it calls; other users keep every method")
    for user, methods in (("explorer", EXPLORER_METHODS), ("faucet", faucet_methods)):
        password = password_file(os.path.join(directory, user))
        salt = secrets.token_hex(16)
        digest = hmac.new(salt.encode(), password.encode(), hashlib.sha256).hexdigest()
        print(f"rpcauth={user}:{salt}${digest}")
        print(f"rpcwhitelist={user}:{whitelist(methods)}")
    print("rpcwhitelistdefault=0")
    return 0


def main():
    if sys.argv[1:2] == ["node-config"] and len(sys.argv) in (3, 4) and sys.argv[3:] in ([], ["--faucet-pq"]):
        return node_config(sys.argv[2], pq=len(sys.argv) == 4)
    logging.basicConfig(level=os.environ.get("PQX_LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(levelname)s %(message)s")
    if sys.argv[1:] == ["rpc-methods"]:
        print("explorer:", whitelist(EXPLORER_METHODS))
        print("faucet:", whitelist(FAUCET_METHODS))
        print("faucet with PQX_FAUCET_PQ_WALLET:", whitelist(sorted(set(FAUCET_METHODS) | set(FAUCET_PQ_METHODS))))
        return 0
    try:
        cfg = config.load()
    except config.ConfigError as e:
        print(f"configuration: {e}", file=sys.stderr)
        return 2
    os.makedirs(cfg.data_dir, exist_ok=True)
    db_path = os.path.join(cfg.data_dir, "index.sqlite")
    record = cfg.record_dir or None
    node = Node(Rpc(cfg.rpc_url, cfg.rpc_user, cfg.rpc_password, EXPLORER_METHODS, record_dir=record, retry=True))
    indexer = Indexer(Rpc(cfg.rpc_url, cfg.rpc_user, cfg.rpc_password, EXPLORER_METHODS, timeout=120, record_dir=record, retry=True), db_path)
    indexer.open()
    faucet = None
    if cfg.faucet_enabled:
        wallet = Rpc(cfg.faucet_rpc_url, cfg.faucet_rpc_user, cfg.faucet_rpc_password, FAUCET_METHODS, wallet=cfg.faucet_wallet)
        pq_wallet = None
        if cfg.faucet_pq_wallet:
            pq_wallet = Rpc(cfg.faucet_rpc_url, cfg.faucet_rpc_user, cfg.faucet_rpc_password, FAUCET_PQ_METHODS,
                            wallet=cfg.faucet_pq_wallet)
        faucet = Faucet(cfg, node, wallet, os.path.join(cfg.data_dir, "faucet.sqlite"), pq_wallet_rpc=pq_wallet)
    app = App(cfg, node, indexer, faucet, db_path)
    server = make_server(app, cfg.listen_host, cfg.listen_port)
    threading.Thread(target=indexer.run, name="indexer", daemon=True).start()

    def stop(*_):
        indexer.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    logging.getLogger("pqexplorer").info("listening on %s:%d%s, faucet %s", cfg.listen_host, cfg.listen_port, cfg.base_path,
                                         "on" if faucet else "off")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
