"""python -m pqexplorer: the indexer thread and the web server, in one process."""

import logging
import os
import signal
import sys
import threading

from . import config
from .faucet import Faucet
from .indexer import Indexer
from .node import Node
from .rpc import EXPLORER_METHODS, FAUCET_METHODS, FAUCET_PQ_METHODS, Rpc, whitelist
from .web import App, make_server


def main():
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
