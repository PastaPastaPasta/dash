#!/usr/bin/env python3
"""Records tests/fixtures/reorg.json.gz from a regtest node of the devnet image.

Starts one node in Docker, makes a chain with a post-quantum output of every key type and a
spend of each, records every block as `getblock <hash> 2` returns it, then makes the node
give up the block with the spends, mines three empty blocks in its place (the spends are back
in the mempool), and at last mines the spends again. Every value in the fixture is an answer
of the node; nothing is edited.

  python3 tests/record_reorg_fixture.py            (needs Docker and a free port 39240)
"""
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pqexplorer.rpc import Rpc, RpcError, RpcUnavailable  # noqa: E402

IMAGE = os.environ.get("PQX_DASHD_IMAGE", "dashpay/dashd:24.1.0-devpr8310.6e96d22a-nonguix")
PORT = int(os.environ.get("PQX_FIXTURE_PORT", "39240"))
NAME = "pqx-fixture"
KINDS = ("shrincs", "slhdsa", "hybrid", "fallback", "mldsa")
METHODS = ("getblockcount", "getblockchaininfo", "getblockhash", "getblock", "getrawmempool", "getrawtransaction", "createwallet",
           "getnewaddress", "pqgetnewaddress", "generatetoaddress", "generateblock", "sendtoaddress", "gettransaction",
           "createrawtransaction", "signrawtransactionwithwallet", "sendrawtransaction", "invalidateblock", "getpqinfo",
           "decodescript", "validateaddress", "getbestchainlock")
OUT = os.path.join(os.path.dirname(__file__), "fixtures", "reorg.json.gz")


def main():
    datadir = tempfile.mkdtemp(prefix="pqx-fixture-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    os.chmod(datadir, 0o700)
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", NAME, "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{datadir}:/data",
                    "-p", f"127.0.0.1:{PORT}:19898", IMAGE, "dashd", "-regtest", "-datadir=/data", "-rpcbind=0.0.0.0",
                    "-rpcallowip=0.0.0.0/0", "-rpcport=19898", "-rpcuser=fixture", "-rpcpassword=fixture",
                    "-pqvbparams=pq:0:9999999999:0:10:8", "-txindex=1", "-rpcserialversion=1", "-fallbackfee=0.0001",
                    "-printtoconsole=0"], check=True, capture_output=True)
    try:
        record(Rpc(f"http://127.0.0.1:{PORT}", "fixture", "fixture", METHODS, wallet="w", timeout=120))
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
        shutil.rmtree(datadir, ignore_errors=True)


def record(rpc):
    for _ in range(120):
        try:
            rpc.call("getblockcount")
            break
        except (RpcUnavailable, RpcError):
            time.sleep(0.5)
    rpc.call("createwallet", "w")
    miner = rpc.call("getnewaddress")
    rpc.call("generatetoaddress", 110, miner)
    assert rpc.call("getpqinfo")["active"]

    fixture = {"image": IMAGE, "blocks": {}, "transactions": {}, "scripts": {}, "addresses": {}, "steps": []}

    def step(name):
        info = rpc.call("getblockchaininfo")
        hashes = [rpc.call("getblockhash", height) for height in range(info["blocks"] + 1)]
        for block_hash in hashes:
            if block_hash not in fixture["blocks"]:
                fixture["blocks"][block_hash] = rpc.call("getblock", block_hash, 2)
        mempool = rpc.call("getrawmempool")
        for txid in mempool:
            fixture["transactions"][txid] = rpc.call("getrawtransaction", txid, True)
        fixture["steps"].append({"name": name, "getblockchaininfo": info, "hashes": hashes, "getrawmempool": mempool})

    addresses = {kind: rpc.call("pqgetnewaddress", "", kind) for kind in KINDS}
    funding = {}
    for kind, address in addresses.items():
        txid = rpc.call("sendtoaddress", address, 10)
        decoded = rpc.call("gettransaction", txid, True, True)["decoded"]
        funding[kind] = (txid, next(o["n"] for o in decoded["vout"] if o["scriptPubKey"].get("address") == address))
    rpc.call("generatetoaddress", 1, miner)
    step("funded")

    legacy = rpc.call("getnewaddress")
    onward = rpc.call("pqgetnewaddress", "", "shrincs")
    spends = {}
    for kind, (txid, vout) in funding.items():
        raw = rpc.call("createrawtransaction", [{"txid": txid, "vout": vout}], {legacy: 4, onward: "5.99"})
        signed = rpc.call("signrawtransactionwithwallet", raw)
        assert signed["complete"], signed
        spends[kind] = rpc.call("sendrawtransaction", signed["hex"])
    step("spends in the mempool")
    spend_block = rpc.call("generatetoaddress", 1, miner)[0]
    rpc.call("generatetoaddress", 1, miner)
    step("chain a")

    rpc.call("invalidateblock", spend_block)
    for _ in range(3):
        rpc.call("generateblock", miner, [])
    step("chain b, spends back in the mempool")
    assert set(spends.values()) <= set(fixture["steps"][-1]["getrawmempool"]), "the spends did not return to the mempool"

    rpc.call("generatetoaddress", 1, miner)
    step("chain b, spends mined again")

    for kind, txid in spends.items():
        leaf = fixture["transactions"][txid]["vin"][0]["txinwitness"][-2]
        fixture["scripts"][leaf] = rpc.call("decodescript", leaf)
    for address in [*addresses.values(), legacy, onward, onward.upper(), "nonsense", "yNotAnAddressAtAll"]:
        fixture["addresses"][address] = rpc.call("validateaddress", address)
    fixture["objects"] = {"addresses": addresses, "funding": {k: v[0] for k, v in funding.items()}, "spends": spends,
                          "legacy": legacy, "onward": onward, "spend_block": spend_block, "miner": miner}
    with gzip.open(OUT, "wt", compresslevel=9) as f:
        json.dump(fixture, f, default=float, separators=(",", ":"))
    print(f"wrote {OUT}: {os.path.getsize(OUT):,} bytes, {len(fixture['blocks'])} blocks, steps "
          f"{[(s['name'], s['getblockchaininfo']['blocks']) for s in fixture['steps']]}")


if __name__ == "__main__":
    main()
