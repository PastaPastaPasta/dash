#!/usr/bin/env python3
"""End to end: the explorer against the regtest network of run_network.sh.

The network must be holding at its first stage ("shadow": certificates form beside the
ChainLocks of the quorums on BLS24-509). The test starts an explorer of its own, checks that
every object the network made is on its pages with the values the node gives, uses the
faucet, then lets the network go on to enforced certificates and checks finality again.

  NET_DIR=/dev/shm/pq-explorer/net python3 e2e/test_e2e.py [--url http://127.0.0.1:8080] [--tape tests/fixtures]

With --url an explorer that is already running is tested (the container image, say): it must
be configured with PQX_PROXY_HOPS=1, a faucet and PQX_FAUCET_PQ_WALLET. With --tape the RPC
answers the explorer got are packed into fixtures for tests/test_pages.py.
"""
import argparse
import gzip
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
import ctl  # noqa: E402
import rpc as node  # noqa: E402
from pqexplorer import pq  # noqa: E402

KEY_LABEL = {"shrincs": "SHRINCS", "slhdsa": "SLH-DSA-SHA2-128s", "hybrid": "Hybrid: secp256k1 + SHRINCS",
             "fallback": "secp256k1", "mldsa": "ML-DSA-44"}
failures = []
passed = 0


def check(what, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        failures.append(what)
        print(f"FAIL  {what} {detail}")


def has(what, text, *needles):
    for needle in needles:
        check(f"{what}: shows {needle!r}", needle in text, f"\n      in: {text[:300]}...")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Explorer:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.opener = urllib.request.build_opener(NoRedirect)

    def fetch(self, path, data=None, ip="198.51.100.1", headers=None):
        request = urllib.request.Request(self.base + path, data=urllib.parse.urlencode(data).encode() if data is not None else None)
        request.add_header("X-Forwarded-For", ip)
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            with self.opener.open(request, timeout=60) as response:
                return response.status, response.read().decode(), response.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), e.headers

    def text(self, path, expect=200):
        """The page as a reader sees it: tags removed, white space folded"""
        status, body, _ = self.fetch(path)
        check(f"GET {path} is {expect}", status == expect, f"(got {status})")
        return fold(body)

    def wait(self, what, path, needle, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if needle in fold(self.fetch(path)[1]):
                check(what, True)
                return
            time.sleep(0.5)
        check(what, False, f"({needle!r} not on {path})")

    def wait_synced(self, timeout=300):
        deadline = time.time() + timeout
        height = node.call("getblockcount", user="admin")
        while time.time() < deadline:
            try:
                health = json.loads(self.fetch("/health")[1])
                if health.get("synced") and health["indexed_height"] >= height:
                    return health
            except (OSError, ValueError):
                pass
            time.sleep(0.5)
        raise SystemExit("the explorer did not reach the node's tip")


def fold(body):
    body = re.sub(r"<(script|style|title)\b.*?</\1>", " ", body, flags=re.S)
    body = re.sub(r"<[^>]+>", " ", body)
    return re.sub(r"\s+", " ", html.unescape(body))


def n(value):
    return f"{value:,}"


def start_explorer(port, data_dir, record_dir):
    with open(f"{ctl.NET_DIR}/control/creds.json") as f:
        users = json.load(f)["users"]
    env = dict(os.environ, PQX_RPC_URL=f"http://127.0.0.1:{node.PORT}", PQX_RPC_USER="explorer", PQX_RPC_PASSWORD=users["explorer"],
               PQX_FAUCET_RPC_URL=f"http://127.0.0.1:{node.PORT}", PQX_FAUCET_RPC_USER="faucet", PQX_FAUCET_RPC_PASSWORD=users["faucet"],
               PQX_FAUCET_WALLET="faucet", PQX_FAUCET_PQ_WALLET="faucetpq", PQX_NETWORK_NAME="pq-regtest", PQX_DATA_DIR=data_dir,
               PQX_LISTEN_HOST="127.0.0.1", PQX_LISTEN_PORT=str(port), PQX_PROXY_HOPS="1", PQX_RPC_RECORD_DIR=record_dir or "",
               PQX_FAUCET_DAILY_CAP="4")
    return subprocess.Popen([sys.executable, "-m", "pqexplorer"], cwd=os.path.join(HERE, ".."), env=env)


# ---- the checks

def chain_pages(x, objects):
    info = node.call("getblockchaininfo", user="explorer")
    home = x.text("/")
    has("front page", home, "What am I looking at", "nothing here is scheduled on mainnet", "Experimental devnet", "Best ChainLock",
        "Latest post-quantum transactions", n(info["blocks"]))
    check("front page: no dates or reasons in the panel", not re.search(r"\b20[2-9]\d\b", home.split("Latest blocks")[0].split("What am I looking at")[1]))

    spend_block = node.call("getblock", [objects["pq"]["spend_block"], 1], user="explorer")
    page = x.text(f"/block/{spend_block['height']}")
    has("block with post-quantum spends", page, spend_block["hash"], f"Transactions ({spend_block['nTx']})",
        f"Without witnesses {n(spend_block['strippedsize'])} B", f"Witnesses {n(spend_block['size'] - spend_block['strippedsize'])} B",
        f"Weight {n(spend_block['weight'])}", "Coinbase payload", f"Payload version {spend_block['cbTx']['version']}",
        f"Extensions {spend_block['cbTx']['extensions']}", f"BLS24-509 switch height {n(spend_block['cbTx']['bls24SwitchHeight'])}",
        "Best ChainLock in coinbase", "ChainLocked", "post-quantum spend")
    check("block by hash is the same page", fold(x.fetch(f"/block/{spend_block['hash']}")[1]) == fold(x.fetch(f"/block/{spend_block['height']}")[1]))
    has("blocks list", x.text("/blocks"), n(info["blocks"]), "ChainLocked")
    has("blocks list, further down", x.text(f"/blocks?before={spend_block['height'] + 1}"), n(spend_block["height"]), "5 post-quantum")
    has("post-quantum transactions list", x.text("/pq"), "post-quantum spend", "post-quantum output")
    x.text("/block/99999999", expect=404)
    x.text("/tx/" + "00" * 32, expect=404)
    x.text("/address/notanaddress", expect=404)
    status, _, headers = x.fetch(f"/search?q={spend_block['height']}")
    check("search by height goes to the block", status == 302 and headers["Location"].endswith(f"/block/{spend_block['height']}"))
    for query, target in ((objects["pq"]["spends"]["hybrid"], "/tx/"), (objects["pq"]["onward"], "/address/"),
                          (objects["pq"]["onward"].upper(), "/address/" + objects["pq"]["onward"]), (spend_block["hash"], "/block/")):
        status, _, headers = x.fetch(f"/search?q={query}")
        check(f"search for {query[:12]}… goes to {target}", status == 302 and target in headers.get("Location", ""))


def pq_pages(x, objects):
    for kind, address in objects["pq"]["addresses"].items():
        page = x.text(f"/address/{address}")
        has(f"{kind} address", page, address, "Post-quantum address", "Bech32m, version 2", "Balance 0.00", "Received 10.00", "Sent 10.00", "Merkle root")
        txid = objects["pq"]["spends"][kind]
        tx = node.call("getrawtransaction", [txid, True], user="explorer")
        witness = tx["vin"][0]["txinwitness"]
        base = (tx["weight"] - tx["size"]) // 3
        page = x.text(f"/tx/{txid}")
        has(f"{kind} spend", page, txid, f"Signed by {KEY_LABEL[kind]}", f"Without witness {n(base)} B", f"Witness {n(tx['size'] - base)} B",
            f"Virtual size {n(tx['vsize'])}", f"Weight {n(tx['weight'])}", f"Witness items ({len(witness)})",
            f"{n(len(witness[0]) // 2)} B", "Confirmed", "ChainLocked", ui_middle(address), ui_middle(objects["pq"]["onward"]),
            "1 post-quantum input", "Fee 0.01")
        check(f"{kind} spend: witness size as the node's serialisation has it", pq.witness_size(witness) + 2 == tx["size"] - base,
              f"({pq.witness_size(witness)} + marker and flag against {tx['size'] - base})")
        page = x.text(f"/tx/{objects['pq']['funding'][kind]}")
        has(f"{kind} funding", page, "1 output to a post-quantum address", "spent in", ui_middle(address))
    onward = objects["pq"]["onward"]
    has("address that received five post-quantum spends", x.text(f"/address/{onward}"), "Balance 29.95", "Unspent outputs (5)", "+5.99")
    has("legacy address", x.text(f"/address/{objects['pq']['legacy']}"), "Key hash address", "Received 20.00")


def ui_middle(text):
    return f"{text[:10]}…{text[-8:]}"


def special_pages(x, objects):
    expect = {
        "13": ("Attestation key update payload", "ProUpAttTx", "attestationKey", "mldsa65", "keyId", "pubKey"),
        "17": ("BLS24-509 operator key update payload", "ProUpBls24Tx", "pubKeyOperatorBls24", "authorizedBy"),
        "19": ("Lattice key registration payload", "ProUpPqTx", "pqKeys", "owner", "voting", "operator", "withdrawalAddress"),
        "1": ("Masternode registration payload", "ProRegTx", "collateralHash"),
        "2": ("Masternode service update payload", "ProUpServTx", "proTxHash"),
    }
    for tx_type, needles in expect.items():
        txid = objects["special"].get(tx_type)
        check(f"the chain has a transaction of type {tx_type}", txid is not None)
        if txid:
            tx = node.call("getrawtransaction", [txid, True], user="explorer")
            has(f"special transaction type {tx_type}", x.text(f"/tx/{txid}"), *needles, f"type {tx_type}, {n(tx['extraPayloadSize'])} bytes")
    if "19" in objects["special"]:
        tx = node.call("getrawtransaction", [objects["special"]["19"], True], user="explorer")
        page = x.text(f"/tx/{objects['special']['19']}")
        for key in tx["proUpPqTx"]["pqKeys"]:
            has("lattice key registration", page, key["keyId"][:16], f"{n(len(key['publicKey']) // 2)} bytes")
    # The node drops the lock of a transaction some blocks after a ChainLock covers it: the page says what the node holds
    # now. A lock that is held is checked on a fresh payment, in faucet().
    for name in ("islock_bls12", "islock_after_switch", "islock_shadow"):
        tx = node.call("getrawtransaction", [objects[name], True], user="explorer")
        has(f"InstantSend transaction ({name})", x.text(f"/tx/{objects[name]}"),
            "InstantSend locked" if tx["instantlock_internal"] else "InstantSend the node holds no InstantSend lock for it")


def masternode_pages(x, state):
    listed = node.call("protx", ["list", "registered", True], user="explorer")
    page = x.text("/masternodes")
    has("masternode list", page, "BLS12-381", "BLS24-509", "Lattice: owner, voting, operator", "Attestation ML-DSA-65", "Withdrawal address",
        f"Registered {len(listed)}", f"Lattice keys {len(listed)}")
    check("masternode list: one row per masternode", all(mn["proTxHash"][:8] in page for mn in listed) and len(listed) == len(state["masternodes"]))
    for mn in listed:
        s = mn["state"]
        page = x.text(f"/masternode/{mn['proTxHash']}")
        has("masternode", page, mn["proTxHash"], "ML-DSA-87", "ML-DSA-44", "ML-DSA-65", s["pq"]["ownerKeyId"][:16], s["pq"]["votingKeyId"][:16],
            s["pq"]["operatorKeyId"][:16], s["pq"]["withdrawalAddress"], s["pubKeyOperator"][:16], s["pubKeyOperatorBls24"][:16],
            f"{len(s['pubKeyOperatorBls24']) // 2} bytes", s["attestationKeys"][0]["keyId"][:16], f"block {n(s['attestationKeys'][0]['registeredHeight'])}",
            mn["collateralAddress"], *payout_texts(s), "Valid")
    status, _, headers = x.fetch(f"/search?q={listed[0]['proTxHash']}")
    check("search for a ProTx hash goes to the masternode", status == 302 and "/masternode/" in headers.get("Location", ""))


def payout_texts(state):
    """A masternode's state has one payout address or, after an update on this build, a list with shares"""
    if "payouts" in state:
        return [f"Payout address {p['address']} {p['reward'] / 100:g}% of the owner's payout" for p in state["payouts"]]
    return [f"Payout address {state['payoutAddress']}"]


def network_page(x, stage):
    deployments = node.call("getdeploymentinfo", user="explorer")["deployments"]
    status = node.call("pqcl", ["status"], user="explorer")
    best = node.call("getbestchainlock", user="explorer")
    quorums = node.call("quorum", ["listextended"], user="explorer")
    page = x.text("/network")
    for name in ("pq", "pqmn", "bls24", "pqcl"):
        has("deployments", page, f"{name} ")
        check(f"deployment {name} is active on the node", deployments[name]["active"])
    has("deployments", page, f"Signing on BLS24-509 from block {n(deployments['bls24']['signing_height'])}", "Conditions met yes",
        f"Masternodes with a key {deployments['bls24']['bls24_switch']['masternodes_registered']} of {deployments['bls24']['bls24_switch']['masternodes_valid']}",
        "Active", n(deployments["pqmn"]["height"]), n(deployments["pqcl"]["height"]))
    committee = status["chainlocksQuorum"]
    has("certificates", page, f"{committee['size']} members, {committee['threshold']} signatures needed, new every {committee['cycleLength']} blocks",
        f"Registered attestation keys {status['registeredKeys']}", f"Enforced from {n(status['stages']['enforcementHeight'])}", "Participation by cycle",
        f"{status['bestCertificate']['signerCount']} signers, {committee['threshold']} needed")
    for name, entries in quorums.items():
        if entries:
            curve = "attestation" if name == committee["name"] else "BLS24-509" if name.endswith("_bls24") else "BLS12-381"
            has("quorums", page, f"{name} {'ML-DSA-65 attestation' if curve == 'attestation' else curve} {len(entries)} active")
            for entry in entries:
                has("quorums", page, f"{list(entry)[0][:8]}…")
    home = x.text("/")
    tip = x.text(f"/block/{best['height']}")
    if stage == "shadow":
        check("the node's best ChainLock is a signature of a quorum on BLS24-509", best["scheme"] == 1 and "proof_scheme" not in best)
        has("finality (shadow stage)", page, f"Best ChainLock block {n(best['height'])} BLS24-509 quorum", "Shadow: certificates form beside quorum ChainLocks",
            "Best certificate")
        has("front page (shadow stage)", home, f"Best ChainLock {n(best['height'])} BLS24-509 quorum")
        has("best locked block (shadow stage)", tip, "ChainLocked BLS24-509 quorum", "ChainLock BLS24-509 quorum for this block")
    else:
        check("the node's best ChainLock is a certificate", best.get("proof_scheme") == "mldsa65" and set(best["signature"]) == {"0"})
        cert = node.call("pqcl", ["getcert", best["height"]], user="explorer")
        has("finality (enforced stage)", page, f"Best ChainLock block {n(best['height'])} ML-DSA-65 certificate", "Enforced: certificates are the ChainLock",
            f"Certificate hash {best['proof_hash'][:16]}")
        has("front page (enforced stage)", home, f"Best ChainLock {n(best['height'])} ML-DSA-65 certificate")
        has("best locked block (enforced stage)", tip, f"ChainLocked ML-DSA-65 certificate · {cert['signerCount']} signers, {committee['threshold']} needed",
            f"Signer bitmap {cert['signers']}", f"Certificate hash {cert['hash'][:16]}", "Best ChainLock in coinbase none")
        before = x.text(f"/block/{status['stages']['enforcementHeight'] - 30}")
        has("a block of the shadow stage, seen from the enforced stage", before, "ChainLocked BLS24-509 quorum")


def faucet(x):
    fresh = [ctl.send("rpc", method="pqgetnewaddress", wallet="default_wallet", params=["", kind]) for kind in ("shrincs", "mldsa")]
    legacy = ctl.send("rpc", method="getnewaddress", wallet="default_wallet")
    status, body, _ = x.fetch("/faucet")
    page = fold(body)
    has("faucet page", page, "Devnet coins have no value", "Faucet balance", "Each request 1.00", "once every hour", "once every 10 min", "Send 1.00")
    balance_before = node.call("getbalances", user="faucet", wallet="faucet")["mine"]["trusted"]
    pq_before = node.call("getbalances", user="faucet", wallet="faucetpq")["mine"]["trusted"]

    def ask(address, ip, token=None, **headers):
        if token is None:  # the form's token is for the network address that asked for the form
            token = re.search(r'name="token" value="([^"]+)"', x.fetch("/faucet", ip=ip)[1]).group(1)
        return x.fetch("/faucet", {"address": address, "token": token}, ip=ip, headers=headers)

    status, body, _ = ask(fresh[0], "203.0.113.5", token="")
    check("faucet: a request without the form's token is refused", status == 400 and "expired" in fold(body))
    status, body, _ = ask(fresh[0], "203.0.113.5", **{"Sec-Fetch-Site": "cross-site"})
    check("faucet: a request from another site is refused", status == 400)
    elsewhere = re.search(r'name="token" value="([^"]+)"', x.fetch("/faucet", ip="192.0.2.99")[1]).group(1)
    status, body, _ = ask(fresh[0], "203.0.113.5", token=elsewhere)
    check("faucet: a token that another network address fetched is refused", status == 400 and "expired" in fold(body))
    status, body, _ = ask("yNotAnAddressAtAll", "203.0.113.5")
    check("faucet: an invalid address is refused with the node's reason", status == 400 and "does not accept this address" in fold(body))
    status, body, _ = ask(fresh[0] + '", 1000', "203.0.113.5")
    check("faucet: an address with anything else in it is refused", status == 400 and "letters and digits" in fold(body))
    check("faucet: nothing was paid so far", node.call("getrawmempool", user="admin") == [])

    # first payment: to a post-quantum address, in upper case, paid from a post-quantum output
    status, _, headers = ask(fresh[0].upper(), "203.0.113.5")
    check("faucet: pays a post-quantum address", status == 303 and "sent=" in headers.get("Location", ""), f"({status})")
    txid = headers["Location"].split("sent=")[1]
    tx = node.call("getrawtransaction", [txid, True], user="explorer")
    paid = [o for o in tx["vout"] if o["scriptPubKey"].get("address") == fresh[0]]
    check("faucet: exactly the configured amount to that address", len(paid) == 1 and paid[0]["valueSat"] == 100_000_000)
    check("faucet: paid from a post-quantum output (the switch is on here)", "txinwitness" in tx["vin"][0])
    x.wait("faucet payment is on the mempool page", "/mempool", f"{txid[:8]}…")
    x.wait("faucet payment shows under the address before it is mined", f"/address/{fresh[0]}", "+1.00 tDASH unconfirmed")
    has("faucet payment", x.text(f"/tx/{txid}"), "In the mempool", "Signed by ML-DSA-44", "not in a block yet")
    has("faucet page after a payment", fold(x.fetch(f"/faucet?sent={txid}")[1]), "Sent.", f"{txid[:8]}…")

    status, body, headers = ask(fresh[0], "203.0.113.77")
    check("faucet: the same address again is refused", status == 429 and "paid recently" in fold(body) and int(headers["Retry-After"]) > 3000)
    status, body, headers = ask(fresh[1], "203.0.113.5")
    check("faucet: another address from the same network address is refused", status == 429 and "network address" in fold(body)
          and 0 < int(headers["Retry-After"]) <= 600)

    # second and third: other visitors; a legacy address too. The post-quantum wallet of this network has two
    # outputs: the third payment finds none that is confirmed and comes from the ordinary wallet.
    status, _, headers = ask(legacy, "203.0.113.6")
    check("faucet: pays a legacy address", status == 303)
    legacy_txid = headers["Location"].split("sent=")[1]
    status, _, headers = ask(fresh[1], "203.0.113.7")
    check("faucet: pays a second post-quantum address", status == 303)
    ordinary = node.call("getrawtransaction", [headers["Location"].split("sent=")[1], True], user="explorer")
    check("faucet: without a post-quantum output ready it pays from ordinary coins", all("txinwitness" not in vin for vin in ordinary["vin"])
          and any(o["scriptPubKey"].get("address") == fresh[1] and o["valueSat"] == 100_000_000 for o in ordinary["vout"]))
    ctl.send("islock", txid=legacy_txid, timeout=180)
    x.wait("InstantSend lock of a faucet payment shows while it is unconfirmed", f"/tx/{legacy_txid}", "InstantSend lock", timeout=30)

    # the daily cap of this run is 4
    extra = [ctl.send("rpc", method="getnewaddress", wallet="default_wallet") for _ in range(2)]
    status, _, _ = ask(extra[0], "203.0.113.8")
    check("faucet: fourth payment within the cap", status == 303)
    status, body, _ = ask(extra[1], "203.0.113.9")
    check("faucet: the daily cap stops the fifth", status == 400 and "limit for the last 24 hours" in fold(body))
    has("faucet page at the cap", x.text("/faucet"), "Left for the last 24 hours 0.00", "The faucet has reached its limit")
    spent = balance_before - node.call("getbalances", user="faucet", wallet="faucet")["mine"]["trusted"]
    check("faucet: the ordinary wallet lost its two payments and their fees, no more", 2 < spent < 2.01, f"({spent})")
    pq_left = node.call("getbalances", user="faucet", wallet="faucetpq")["mine"]
    check("faucet: the post-quantum wallet lost its two payments and their fees, no more",
          abs(pq_before - 2 - 0.002 - pq_left["trusted"] - pq_left["untrusted_pending"]) < 1e-6, f"({pq_before} -> {pq_left})")

    ctl.send("mine_tx")
    x.wait_synced()
    has("faucet payment after a block", x.text(f"/tx/{txid}"), "Confirmed", "1 confirmations")
    has("paid address after a block", x.text(f"/address/{fresh[0]}"), "Balance 1.00", "Unspent outputs (1)", "+1.00")
    locked = ctl.send("chainlock")
    x.wait_synced()
    x.wait("a new block gets its ChainLock on the page", f"/block/{locked}", "ChainLocked", timeout=30)
    return txid


def pack_tape(record_dir, out_path, objects, keep=None):
    tape = {}
    for name in sorted(os.listdir(record_dir)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(record_dir, name)) as f:
            entry = json.load(f)
        if keep is None or keep(entry["method"], entry["params"]):
            tape[name[:-5]] = {key: entry["answer"][key] for key in ("result", "error")}
    with gzip.open(out_path, "wt", compresslevel=9) as f:
        json.dump({"objects": objects, "tape": tape}, f, separators=(",", ":"))
    print(f"wrote {out_path}: {os.path.getsize(out_path):,} bytes, {len(tape)} answers")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url")
    parser.add_argument("--port", type=int, default=39231)
    parser.add_argument("--tape", help="directory to write network-shadow.json.gz and network.json.gz into")
    parser.add_argument("--keep-going", action="store_true", help="do not send the network on to the enforced stage")
    args = parser.parse_args()
    state = ctl.state()
    if state["stage"] != "shadow":
        raise SystemExit(f"the network is at stage {state['stage']}: start a fresh one (e2e/run_network.sh)")
    ctl.clock()
    work = tempfile.TemporaryDirectory(prefix="pqx-e2e-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    record_dir = os.path.join(work.name, "record") if args.tape and not args.url else None
    process = None if args.url else start_explorer(args.port, os.path.join(work.name, "data"), record_dir)
    x = Explorer(args.url or f"http://127.0.0.1:{args.port}")
    try:
        x.wait_synced()
        objects = state["objects"]
        chain_pages(x, objects)
        pq_pages(x, objects)
        special_pages(x, objects)
        masternode_pages(x, state)
        network_page(x, "shadow")
        if record_dir:
            pack_tape(record_dir, os.path.join(args.tape, "network-shadow.json.gz"), objects,
                      keep=lambda method, params: method not in ("getblock", "getblockhash", "getrawtransaction", "decodescript"))
        faucet_txid = faucet(x)
        if not args.keep_going:
            ctl.send("continue")
            state = ctl.wait_stage("enforced")
            ctl.clock()
            x.wait_synced()
            network_page(x, "enforced")
            update = state["objects"]["update_service"]
            has("service update of a masternode with every key", x.text(f"/tx/{update['txid']}"), "Masternode service update payload",
                update["proTxHash"][:16])
            has("an old post-quantum spend from the enforced stage", x.text(f"/tx/{state['objects']['pq']['spends']['slhdsa']}"),
                "Signed by SLH-DSA-SHA2-128s", "ChainLocked")
            if record_dir:
                # every page the fixture test renders, once more, with the network at rest
                switch = node.call("getdeploymentinfo", user="explorer")["deployments"]["bls24"]["signing_height"]
                for path in ("/", "/blocks", "/pq", "/mempool", "/masternodes", "/network", f"/tx/{faucet_txid}", f"/block/{switch - 40}"):
                    x.fetch(path)
                chain_pages(x, state["objects"])
                pq_pages(x, state["objects"])
                special_pages(x, state["objects"])
                masternode_pages(x, state)
                pack_tape(record_dir, os.path.join(args.tape, "network.json.gz"), dict(state["objects"], faucet_txid=faucet_txid,
                                                                                         masternodes=state["masternodes"]))
    finally:
        if process:
            process.terminate()
            process.wait(timeout=20)
        work.cleanup()
    print(f"{passed} checks passed, {len(failures)} failed")
    for failure in failures:
        print(f"  failed: {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
