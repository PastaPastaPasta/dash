#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Registers the lattice keys, the operator key on BLS24-509 and the attestation key of every
masternode of a devnet, over RPC. See README.md beside this file.

    pq_register.py CONFIG keygen     make every key; write the dash.conf lines per masternode
    pq_register.py CONFIG lattice    lattice owner, voting and operator keys, and a withdrawal address
    pq_register.py CONFIG bls24      operator key on BLS24-509
    pq_register.py CONFIG attest     ML-DSA-65 attestation key (made on each masternode)
    pq_register.py CONFIG status     what the chain says of every masternode

Every subcommand can be run again: what the chain already has is skipped, what was sent and is
not mined yet is waited for. Secrets go to the state file and to conf/<name>.conf (both of mode
0600), never to stdout unless --show-secrets is given. Python 3 standard library only.
"""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request


class RpcError(Exception):
    pass


class Rpc:
    def __init__(self, conf):
        self.url = conf["url"]
        token = base64.b64encode(f"{conf['user']}:{conf['password']}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}

    def __call__(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": "pqreg", "method": method, "params": list(params)}).encode()
        request = urllib.request.Request(self.url, data=body, headers=self.headers)
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                reply = json.loads(response.read())
        except urllib.error.HTTPError as e:
            try:
                reply = json.loads(e.read())
            except ValueError:
                raise RpcError(f"{method}: HTTP {e.code}") from None
        if reply.get("error"):
            raise RpcError(f"{method}: {reply['error'].get('message')} ({reply['error'].get('code')})")
        return reply["result"]


class State:
    def __init__(self, path):
        self.path = path
        self.data = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)

    def of(self, pro_tx_hash):
        return self.data.setdefault(pro_tx_hash, {})

    def save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=1)
        os.replace(tmp, self.path)


def say(text):
    print(text, flush=True)


def deployment_active(wallet, name):
    info = wallet("getdeploymentinfo")["deployments"].get(name)
    if info is None:
        sys.exit(f"This node has no deployment '{name}': it is not on the combined build, or was not given its options.")
    return bool(info.get("active"))


def wait_mined(wallet, txids, what, timeout=3600):
    """Waits until every transaction has a confirmation"""
    pending = dict(txids)
    start = time.time()
    while pending:
        for name, txid in list(pending.items()):
            try:
                if wallet("getrawtransaction", txid, True).get("confirmations", 0) >= 1:
                    say(f"  {name}: {what} mined ({txid})")
                    del pending[name]
            except RpcError:
                pass  # not known to this node yet
        if pending:
            if time.time() - start > timeout:
                sys.exit(f"Not mined after {timeout} s: {pending}. Run the same subcommand again later.")
            time.sleep(15)


def fee_addresses(wallet, state, masternodes, stage, amount):
    """One funded address of the wallet per masternode and stage, so that no fee waits for another's change"""
    missing = [mn for mn in masternodes if f"fee_{stage}" not in state.of(mn["proTxHash"])]
    if not missing:
        return
    outputs = {}
    for mn in missing:
        address = wallet("getnewaddress")
        state.of(mn["proTxHash"])[f"fee_{stage}"] = address
        outputs[address] = amount
    state.save()
    txid = wallet("sendmany", "", outputs)
    say(f"Funded {len(outputs)} fee addresses for stage '{stage}' with {amount} each: {txid}")
    wait_mined(wallet, {"fee funding": txid}, "funding")


def cmd_keygen(config, wallet, state, args):
    os.makedirs("conf", exist_ok=True)
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        for role in ("owner", "voting", "operator"):
            if f"pq_{role}" not in entry:
                made = wallet("protx", "pq_keygen", role)
                entry[f"pq_{role}"] = {"seed": made["seed"], "keyId": made["keyId"]}
                state.save()
        if "bls24" not in entry:
            made = wallet("bls24", "generate")
            entry["bls24"] = {"secret": made["secret"], "public": made["public"]}
            state.save()
        lines = [f"masternodepqkey={entry['pq_operator']['seed']}", f"masternodebls24privkey={entry['bls24']['secret']}"]
        path = os.path.join("conf", f"{mn['name']}.conf")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        say(f"{mn['name']}: keys ready; the two dash.conf lines are in {path}")
        if args.show_secrets:
            say("  " + "\n  ".join(lines))
    say(f"All secrets are in {state.path} (mode 0600). Keep it: the owner seed controls the masternode from stage A on.")
    say("Add each masternode's two lines to its dash.conf in the restart that brings the consensus options.")


def cmd_lattice(config, wallet, state, args):
    if not deployment_active(wallet, "pqmn"):
        sys.exit("deployments.pqmn is not active yet.")
    fee_addresses(wallet, state, config["masternodes"], "lattice", config.get("fee_amount", 0.05))
    sent = {}
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        if "pq_owner" not in entry:
            sys.exit("Run 'keygen' first.")
        chain = wallet("protx", "info", mn["proTxHash"])["state"].get("pq", {})
        if chain.get("ownerKeyId") == entry["pq_owner"]["keyId"] and chain.get("operatorKeyId") == entry["pq_operator"]["keyId"]:
            say(f"  {mn['name']}: lattice keys already registered")
            continue
        if "tx_lattice" not in entry:
            entry.setdefault("withdrawal_address", mn.get("withdrawal_address") or wallet("getnewaddress"))
            state.save()
            keys = {role: entry[f"pq_{role}"]["seed"] for role in ("owner", "voting", "operator")}
            result = wallet("protx", "pq_register", mn["proTxHash"], keys, entry["withdrawal_address"], "", entry["fee_lattice"])
            entry["tx_lattice"] = result["txid"]
            state.save()
            for warning in result.get("warnings", []):
                say(f"  {mn['name']}: warning: {warning}")
        sent[mn["name"]] = entry["tx_lattice"]
    wait_mined(wallet, sent, "lattice key registration")
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        chain = wallet("protx", "info", mn["proTxHash"])["state"].get("pq", {})
        ok = (chain.get("ownerKeyId"), chain.get("votingKeyId"), chain.get("operatorKeyId"), chain.get("withdrawalAddressSet")) == (
            entry["pq_owner"]["keyId"], entry["pq_voting"]["keyId"], entry["pq_operator"]["keyId"], True)
        say(f"  {mn['name']}: {'ok' if ok else 'NOT AS EXPECTED: ' + json.dumps(chain)}; withdrawal address {entry.get('withdrawal_address')}")
        try:
            status = Rpc(mn["rpc"])("masternode", "status").get("pqOperatorKey", {})
            say(f"    its node: pqOperatorKey {status.get('status')}")
        except (RpcError, OSError) as e:
            say(f"    its node: not reachable ({e})")
    say(f"protx pq_status: {json.dumps(wallet('protx', 'pq_status'))}")


def cmd_bls24(config, wallet, state, args):
    if not deployment_active(wallet, "bls24"):
        sys.exit("deployments.bls24 is not active yet.")
    fee_addresses(wallet, state, config["masternodes"], "bls24", config.get("fee_amount", 0.05))
    sent = {}
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        if "bls24" not in entry:
            sys.exit("Run 'keygen' first.")
        if wallet("protx", "info", mn["proTxHash"])["state"].get("pubKeyOperatorBls24") == entry["bls24"]["public"]:
            say(f"  {mn['name']}: BLS24-509 key already registered")
            continue
        if "tx_bls24" not in entry:
            entry["tx_bls24"] = wallet("protx", "update_bls24_key", mn["proTxHash"], entry["bls24"]["secret"],
                                       mn["operator_bls_secret"], entry["fee_bls24"])
            state.save()
        sent[mn["name"]] = entry["tx_bls24"]
    wait_mined(wallet, sent, "BLS24-509 key registration")
    for mn in config["masternodes"]:
        registered = wallet("protx", "info", mn["proTxHash"])["state"].get("pubKeyOperatorBls24")
        say(f"  {mn['name']}: {'ok' if registered == state.of(mn['proTxHash'])['bls24']['public'] else 'NOT REGISTERED'}")
    info = wallet("getdeploymentinfo")["deployments"]["bls24"]
    say(f"switch: {json.dumps(info.get('bls24_switch', {'signing_height': info.get('signing_height')}))}")
    say("Each masternode's node must run with its masternodebls24privkey line from now on (conf/<name>.conf).")


def reachable(mn):
    try:
        Rpc(mn["rpc"])("getblockcount")
        return None
    except (RpcError, OSError) as e:
        return str(e)


def cmd_attest(config, wallet, state, args):
    if not deployment_active(wallet, "pqcl"):
        sys.exit("deployments.pqcl is not active yet.")
    # The key is made on the masternode itself: nothing is sent before every one of them answers
    unreachable = {mn["name"]: error for mn in config["masternodes"] if (error := reachable(mn)) is not None}
    if unreachable:
        sys.exit(f"The RPC of these masternodes does not answer from here: {json.dumps(unreachable)}")
    fee_addresses(wallet, state, config["masternodes"], "attest", config.get("fee_amount", 0.05))
    sent = {}
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        registered = wallet("protx", "info", mn["proTxHash"])["state"].get("attestationKeys", [])
        if entry.get("att_key_id") and any(key["keyId"] == entry["att_key_id"] for key in registered):
            say(f"  {mn['name']}: attestation key already registered")
            continue
        if "tx_attest" not in entry:
            node = Rpc(mn["rpc"])
            if "att_key_id" not in entry:
                entry["att_key_id"] = node("pqcl", "keygen", "mldsa65")["keyId"]
                state.save()
            registration = node("pqcl", "registration", mn["proTxHash"], entry["att_key_id"])["registration"]
            entry["tx_attest"] = wallet("protx", "pqcl_register", mn["proTxHash"], registration, mn["operator_bls_secret"],
                                        entry["fee_attest"])
            state.save()
        sent[mn["name"]] = entry["tx_attest"]
    wait_mined(wallet, sent, "attestation key registration")
    for mn in config["masternodes"]:
        entry = state.of(mn["proTxHash"])
        registered = wallet("protx", "info", mn["proTxHash"])["state"].get("attestationKeys", [])
        ok = any(key["keyId"] == entry.get("att_key_id") and key["scheme"] == "mldsa65" for key in registered)
        say(f"  {mn['name']}: {'ok' if ok else 'NOT REGISTERED'} ({entry.get('att_key_id')})")
    status = wallet("pqcl", "status")
    say(f"pqcl status: registeredKeys {status.get('registeredKeys')}, tipQuorum valid {status.get('tipQuorum', {}).get('valid')}, "
        f"enforced {status.get('enforced')}")


def cmd_status(config, wallet, state, args):
    deployments = wallet("getdeploymentinfo")["deployments"]
    say(f"height {wallet('getblockcount')}; " + ", ".join(
        f"{name} {'active' if deployments.get(name, {}).get('active') else 'not active'}" for name in ("pqmn", "bls24", "pqcl")))
    for mn in config["masternodes"]:
        chain = wallet("protx", "info", mn["proTxHash"])["state"]
        say(f"  {mn['name']}: lattice {'yes' if chain.get('pq', {}).get('operatorKeyId') else 'no'}, "
            f"BLS24-509 {'yes' if chain.get('pubKeyOperatorBls24') else 'no'}, "
            f"attestation {[key['scheme'] for key in chain.get('attestationKeys', [])] or 'no'}, "
            f"PoSeBanHeight {chain.get('PoSeBanHeight')}; its RPC {reachable(mn) or 'answers'}")
    try:
        say(f"best ChainLock: {json.dumps({k: v for k, v in wallet('getbestchainlock').items() if k in ('height', 'scheme', 'proof_scheme')})}")
    except RpcError as e:
        say(f"best ChainLock: {e}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("config")
    parser.add_argument("command", choices=["keygen", "lattice", "bls24", "attest", "status"])
    parser.add_argument("--show-secrets", action="store_true", help="also print the dash.conf lines (keygen)")
    args = parser.parse_args()
    if os.stat(args.config).st_mode & 0o077:
        say(f"Warning: {args.config} holds the operator secrets and can be read by others: chmod 600 it.")
    with open(args.config, encoding="utf-8") as f:
        config = json.load(f)
    wallet = Rpc(config["wallet"])
    state = State(config.get("state", "pq-register-keys.json"))
    {"keygen": cmd_keygen, "lattice": cmd_lattice, "bls24": cmd_bls24, "attest": cmd_attest, "status": cmd_status}[args.command](
        config, wallet, state, args)


if __name__ == "__main__":
    main()
