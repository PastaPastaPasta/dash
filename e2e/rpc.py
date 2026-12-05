#!/usr/bin/env python3
"""Call node 0 of the regtest network from the host: rpc.py [-u user] [-w wallet] method [json params...]"""
import base64
import json
import os
import sys
import urllib.request

NET_DIR = os.environ.get("NET_DIR", "/dev/shm/pq-explorer/net")
PORT = int(os.environ.get("RPC_PORT", "39220"))


def creds(user):
    if user == "admin":
        with open(f"{NET_DIR}/run/node0/regtest/.cookie") as f:
            return f.read().strip().split(":", 1)
    with open(f"{NET_DIR}/control/creds.json") as f:
        return user, json.load(f)["users"][user]


def call(method, params=(), user="admin", wallet=None):
    name, password = creds(user)
    url = f"http://127.0.0.1:{PORT}/" + (f"wallet/{wallet}" if wallet is not None else "")
    request = urllib.request.Request(url, json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": list(params)}).encode())
    request.add_header("Authorization", "Basic " + base64.b64encode(f"{name}:{password}".encode()).decode())
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.load(response)["result"]
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        raise SystemExit(f"HTTP {e.code}: {body[:500]}")


if __name__ == "__main__":
    args = sys.argv[1:]
    user, wallet = "admin", None
    while args and args[0] in ("-u", "-w"):
        if args[0] == "-u":
            user = args[1]
        else:
            wallet = args[1]
        args = args[2:]
    params = []
    for a in args[1:]:
        try:
            params.append(json.loads(a))
        except ValueError:
            params.append(a)
    print(json.dumps(call(args[0], params, user, wallet), indent=1))
