#!/usr/bin/env python3
"""End to end against a network in the devnet's state (e2e/scenario/pqx_devnet.py, started by
SCENARIO=pqx_devnet NETWORK=host e2e/run_network.sh) and the explorer as it is deployed: on a plain
node of its own with the faucet's wallet (e2e/run_plain_node.sh).

  --url      the explorer under test, configured with a faucet that pays from ordinary coins only (no
             PQX_FAUCET_PQ_WALLET), either directly (PQX_PROXY_HOPS=0) or through one reverse proxy
             (e2e/run_proxy.sh, PQX_PROXY_HOPS=1)
  --plain    the plain node's RPC port; its datadir is <NET_DIR>/plain/data, its container pqx-plain
  --noindex  an explorer without a faucet pointed at node 1, which runs without -txindex
  --tape     a directory: an explorer from the source tree records what it asks the node at the
             first two holds, for tests/test_pages.py

Visitors are told apart by the source address of their connection (127.0.1.2, ...), so the faucet's
limits are checked by the address the explorer or its proxy sees, not by what a header says.
"""
import argparse
import base64
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ctl  # noqa: E402
import rpc as node  # noqa: E402
import test_e2e as e2e  # noqa: E402
from test_e2e import check, fold, has, n  # noqa: E402


class PlainNode:
    """The explorer's own node, by its cookie"""

    def __init__(self, port):
        self.port = port
        self.dir = os.path.join(ctl.NET_DIR, "plain")

    def call(self, method, params=(), wallet=None):
        with open(os.path.join(self.dir, "data", "regtest", ".cookie")) as f:
            auth = base64.b64encode(f.read().strip().encode()).decode()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        connection.request("POST", f"/wallet/{wallet}" if wallet else "/", json.dumps({"id": 1, "method": method, "params": list(params)}),
                           {"Authorization": f"Basic {auth}"})
        answer = json.loads(connection.getresponse().read(), parse_float=float)
        connection.close()
        if answer.get("error"):
            raise RuntimeError(answer["error"])
        return answer["result"]

    def roll(self, line):
        """Stage D on this node: the line in its dash.conf, then a restart"""
        with open(os.path.join(self.dir, "dash.conf"), "a") as f:
            f.write(line + "\n")
        subprocess.run(["docker", "restart", "pqx-plain"], check=True, capture_output=True)


def follows(plain, stage):
    """The plain node has node 0's tip and its best ChainLock"""
    def same():
        try:
            return (plain.call("getbestblockhash") == node.call("getbestblockhash", user="admin")
                    and plain.call("getbestchainlock")["blockhash"] == node.call("getbestchainlock", user="admin")["blockhash"])
        except Exception:
            return False
    deadline = time.time() + 120
    while not same() and time.time() < deadline:
        time.sleep(1)
    check(f"{stage}: the plain node has node 0's tip and best ChainLock", same())
    info = plain.call("getblockchaininfo")
    check(f"{stage}: the plain node is out of initial block download", not info["initialblockdownload"])
    peers = plain.call("getpeerinfo")
    check(f"{stage}: the plain node has exactly one peer, node 0", len(peers) == 1, str([p["addr"] for p in peers]))


class Visitor:
    """A browser at one source address"""

    def __init__(self, base, source):
        self.url = urllib.parse.urlsplit(base)
        self.source = source

    def fetch(self, path, form=None, headers=()):
        connection = http.client.HTTPConnection(self.url.hostname, self.url.port, timeout=60, source_address=(self.source, 0))
        body = urllib.parse.urlencode(form) if form is not None else None
        connection.putrequest("POST" if form is not None else "GET", path)
        for key, value in headers:
            connection.putheader(key, value)
        if body is not None:
            connection.putheader("Content-Type", "application/x-www-form-urlencoded")
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body.encode() if body is not None else None)
        response = connection.getresponse()
        answer = response.status, response.read().decode(), response.headers
        connection.close()
        return answer

    def ask(self, address, headers=()):
        token = re.search(r'name="token" value="([^"]+)"', self.fetch("/faucet", headers=headers)[1]).group(1)
        return self.fetch("/faucet", {"address": address, "token": token}, headers=headers)


def no_certificates(x, stage):
    status = node.call("pqcl", ["status"], user="explorer")
    check(f"{stage}: certificates are active, without a key and without enforcement",
          status["active"] and status["registeredKeys"] == 0 and not status["enforced"] and status["stages"]["enforcementHeight"] is None, str(status))
    tip = node.call("getblockcount", user="admin")
    status_code, body, _ = x.fetch("/network")
    page = fold(body)
    check(f"{stage}: network page is 200", status_code == 200)
    has(f"{stage}: network page", page, "Active, no certificates: no masternode has registered an attestation key", "Enforced from not scheduled",
        "Registered attestation keys 0", f"Active from {n(status['stages']['activationHeight'])}", "Committee at the tip 0 members not valid")
    check(f"{stage}: network page does not speak of certificates that form", "Shadow" not in page and "Best certificate" not in page)
    check(f"{stage}: network page shows no error", "error" not in page.lower() and "not answering" not in page)
    has(f"{stage}: block page", x.text(f"/block/{tip}"), "Certificate None: no masternode has registered an attestation key.")
    has(f"{stage}: a block from before the certificates", x.text(f"/block/{status['stages']['activationHeight'] - 1}"), "ChainLocked")
    check(f"{stage}: a block from before the certificates has no certificate row",
          "Certificate None" not in x.text(f"/block/{status['stages']['activationHeight'] - 1}"))
    return page


def finality(x, stage, scheme_label):
    best = node.call("getbestchainlock", user="explorer")
    page = x.text("/network")
    has(f"{stage}: finality", page, f"Best ChainLock block {n(best['height'])} {scheme_label} quorum")
    has(f"{stage}: front page", x.text("/"), f"Best ChainLock {n(best['height'])} {scheme_label} quorum", "What am I looking at")
    has(f"{stage}: best locked block", x.text(f"/block/{best['height']}"), f"ChainLocked {scheme_label} quorum",
        f"ChainLock {scheme_label} quorum for this block")
    return best


def deployments(x, stage):
    info = node.call("getdeploymentinfo", user="explorer")["deployments"]
    page = x.text("/network")
    for name in ("pqmn", "bls24", "pqcl"):
        check(f"{stage}: {name} is active on the node", info[name]["active"])
        has(f"{stage}: deployments", page, f"{name} ")
    has(f"{stage}: deployments", page, f"pqmn Lattice masternode keys Active {n(info['pqmn']['height'])}",
        f"bls24 Quorums on BLS24-509 Active {n(info['bls24']['height'])}", f"pqcl ChainLock certificates Active {n(info['pqcl']['height'])}")
    return info, page


def masternodes(x, stage):
    listed = node.call("protx", ["list", "registered", True], user="explorer")
    page = x.text("/masternodes")
    has(f"{stage}: masternode list", page, f"Registered {len(listed)}", f"Lattice keys {len(listed)}", f"BLS24-509 operator key {len(listed)}",
        "Attestation key 0")
    for mn in listed:
        s = mn["state"]
        has(f"{stage}: masternode", x.text(f"/masternode/{mn['proTxHash']}"), mn["proTxHash"], "Valid", s["pq"]["ownerKeyId"][:16],
            s["pq"]["operatorKeyId"][:16], s["pubKeyOperatorBls24"][:16], s["pq"]["withdrawalAddress"])


def special(x, stage, objects):
    expect = {"17": ("BLS24-509 operator key update payload", "ProUpBls24Tx", "pubKeyOperatorBls24"),
              "19": ("Lattice key registration payload", "ProUpPqTx", "role owner", "role voting", "role operator", "withdrawalAddress")}
    for tx_type, needles in expect.items():
        txid = objects["special"].get(tx_type)
        check(f"{stage}: the chain has a transaction of type {tx_type}", txid is not None)
        if txid:
            has(f"{stage}: special transaction type {tx_type}", x.text(f"/tx/{txid}"), *needles, "Confirmed")


def preswitch(x, objects, stage="preswitch"):
    info, page = deployments(x, stage)
    switch = info["bls24"]["bls24_switch"]
    check(f"{stage}: the switch is not decided", "signing_height" not in info["bls24"] and not switch["ready"], str(switch))
    has(f"{stage}: the switch", page, "Signing on BLS24-509 not decided yet",
        f"Masternodes with a key {switch['masternodes_registered']} of {switch['masternodes_valid']}", "Conditions met not yet",
        f"Next decision at {n(switch['next_decision_height'])}")
    no_certificates(x, stage)
    finality(x, stage, "BLS12-381")
    masternodes(x, stage)
    special(x, stage, objects)


def switched(x, objects, stage="switched"):
    info, page = deployments(x, stage)
    signing = info["bls24"]["signing_height"]
    has(f"{stage}: the switch", page, f"Signing on BLS24-509 from block {n(signing)}", "Conditions met yes")
    for name, entries in node.call("quorum", ["listextended"], user="explorer").items():
        if entries and name.endswith("_bls24"):
            has(f"{stage}: quorums", page, f"{name} BLS24-509 {len(entries)} active")
    no_certificates(x, stage)
    finality(x, stage, "BLS24-509")
    has(f"{stage}: a block from before the switch", x.text(f"/block/{signing - 30}"), "ChainLocked BLS12-381 quorum")
    tx = node.call("getrawtransaction", [objects["islock_after_switch"], True], user="explorer")
    has(f"{stage}: InstantSend after the switch", x.text(f"/tx/{objects['islock_after_switch']}"),
        "InstantSend locked" if tx["instantlock_internal"] else "the node holds no InstantSend lock for it")


def outputs(x, objects, stage="outputs"):
    info, page = deployments(x, stage)
    has(f"{stage}: outputs", page, f"pq Post-quantum outputs, witness section and Bech32m addresses Active {n(info['pq']['height'])}",
        "Post-quantum outputs active")
    no_certificates(x, stage)
    finality(x, stage, "BLS24-509")
    e2e.chain_pages(x, objects)
    e2e.pq_pages(x, objects)


def faucet(base, stage, ordinal, plain):
    """Ordinary coins only, limits by the address the proxy saw. Each stage uses its own source addresses."""
    first, second, third = (Visitor(base, f"127.0.{ordinal}.{i}") for i in (2, 3, 4))
    status, body, _ = first.fetch("/faucet")
    page = fold(body)
    has(f"{stage}: faucet page", page, "Devnet coins have no value", "Faucet balance", "Each request 1.00", "Send 1.00")
    wallet = lambda: ctl.send("rpc", method="getnewaddress", wallet="default_wallet")  # noqa: E731
    pq_active = node.call("getpqinfo", user="explorer")["active"]
    to_pq = ctl.send("rpc", method="pqgetnewaddress", wallet="default_wallet", params=["", "mldsa"]) if pq_active else None
    a, b, c = (to_pq or wallet()), wallet(), wallet()
    before = plain.call("getbalances", wallet="faucet")["mine"]["trusted"]

    status, _, headers = first.ask(a.upper() if to_pq else a)
    check(f"{stage}: faucet pays {'a post-quantum' if to_pq else 'an'} address", status == 303 and "sent=" in headers.get("Location", ""), f"({status})")
    txid = headers["Location"].split("sent=")[1] if status == 303 else None
    if txid:
        tx = plain.call("getrawtransaction", [txid, True])
        deadline = time.time() + 60
        while txid not in node.call("getrawmempool", user="admin") and time.time() < deadline:
            # node 0 asks an inbound peer for a transaction after a delay by its clock, which stands still here
            ctl.send("bump", seconds=1)
            time.sleep(0.5)
        check(f"{stage}: faucet: the payment reaches node 0's mempool", txid in node.call("getrawmempool", user="admin"))
        paid = [o for o in tx["vout"] if o["scriptPubKey"].get("address") == a]
        check(f"{stage}: faucet: exactly the configured amount", len(paid) == 1 and paid[0]["valueSat"] == 100_000_000)
        check(f"{stage}: faucet: paid from ordinary coins", all("txinwitness" not in vin for vin in tx["vin"]))
        mine = plain.call("gettransaction", [txid], wallet="faucet")
        check(f"{stage}: faucet: the payment is the faucet wallet's", mine["txid"] == txid and float(mine["amount"]) == -1.0)

    spoofed = [("X-Forwarded-For", "203.0.113.50")]
    status, body, _ = first.ask(b, headers=spoofed)
    check(f"{stage}: faucet: a forged X-Forwarded-For does not make a second visitor", status == 429 and "network address" in fold(body), f"({status})")
    status, body, _ = first.ask(b, headers=[("X-Forwarded-For", "203.0.113.51"), ("X-Forwarded-For", "203.0.113.52")])
    check(f"{stage}: faucet: nor do two such headers", status == 429 and "network address" in fold(body), f"({status})")
    status, body, _ = second.ask(a)
    check(f"{stage}: faucet: the same address from another visitor is refused", status == 429 and "paid recently" in fold(body), f"({status})")
    status, _, headers = third.ask(c)
    check(f"{stage}: faucet: another visitor is paid", status == 303, f"({status})")
    spent = before - plain.call("getbalances", wallet="faucet")["mine"]["trusted"]
    check(f"{stage}: faucet: two payments and their fees left the faucet wallet, no more", 2 < spent < 2.001, f"({spent})")
    return txid


def noindex(x, stage, objects):
    """An explorer on a node without -txindex: every page from the explorer's own index"""
    x.wait_synced()
    for tx_type in ("17", "19"):
        if objects["special"].get(tx_type):
            has(f"{stage} (no -txindex): special transaction", x.text(f"/tx/{objects['special'][tx_type]}"), "Confirmed")
    if "pq" in objects:
        has(f"{stage} (no -txindex): post-quantum spend", x.text(f"/tx/{objects['pq']['spends']['slhdsa']}"), "Signed by SLH-DSA-SHA2-128s")
    best = node.call("getbestchainlock", user="explorer")
    has(f"{stage} (no -txindex): front page", x.text("/"), f"Best ChainLock {n(best['height'])}")
    x.text("/network")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--plain", type=int, default=39270)
    parser.add_argument("--noindex")
    parser.add_argument("--tape")
    parser.add_argument("--port", type=int, default=39265)
    args = parser.parse_args()
    if ctl.state()["stage"] != "preswitch":
        raise SystemExit("the network is not at its first hold: start a fresh one")
    ctl.clock()
    work = tempfile.TemporaryDirectory(prefix="pqx-devnet-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    record_dir = os.path.join(work.name, "record") if args.tape else None
    process = e2e.start_explorer(args.port, os.path.join(work.name, "data"), record_dir) if args.tape else None
    explorers = [e2e.Explorer(args.url)] + ([e2e.Explorer(f"http://127.0.0.1:{args.port}")] if process else [])
    unindexed = e2e.Explorer(args.noindex) if args.noindex else None
    plain = PlainNode(args.plain)
    stages = (("preswitch", preswitch), ("switched", switched), ("outputs", outputs))
    try:
        for ordinal, (stage, checks) in enumerate(stages):
            if ordinal:
                if stage == "outputs":
                    plain.roll(ctl.state()["pqvbparams"])
                ctl.send("continue")
                ctl.wait_stage(stage)
                ctl.clock()
            objects = ctl.state()["objects"]
            follows(plain, stage)
            for x in explorers:
                x.wait_synced()
                checks(x, objects)
            if unindexed:
                noindex(unindexed, stage, objects)
            if record_dir and stage != "outputs":
                e2e.pack_tape(record_dir, os.path.join(args.tape, f"devnet-{stage}.json.gz"), objects,
                              keep=lambda method, params: method not in ("getblock", "getblockhash", "getrawtransaction", "decodescript", "validateaddress"))
                for name in os.listdir(record_dir):
                    os.unlink(os.path.join(record_dir, name))
            faucet(args.url, stage, ordinal + 1, plain)
    finally:
        if process:
            process.terminate()
            process.wait(timeout=20)
        work.cleanup()
    print(f"{e2e.passed} checks passed, {len(e2e.failures)} failed")
    for failure in e2e.failures:
        print(f"  failed: {failure}")
    return 1 if e2e.failures else 0


if __name__ == "__main__":
    sys.exit(main())
