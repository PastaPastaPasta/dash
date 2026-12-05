#!/usr/bin/env bash
# Runs the explorer from the source tree against node 0 of the regtest network (see run_network.sh).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
NET_DIR="${NET_DIR:-/dev/shm/pq-explorer/net}"
creds() { python3 -c "import json,sys;print(json.load(open('$NET_DIR/control/creds.json'))['users'][sys.argv[1]])" "$1"; }
export PQX_RPC_URL="http://127.0.0.1:${RPC_PORT:-39220}"
export PQX_RPC_USER=explorer PQX_RPC_PASSWORD="$(creds explorer)"
export PQX_FAUCET_RPC_URL="$PQX_RPC_URL" PQX_FAUCET_RPC_USER=faucet PQX_FAUCET_RPC_PASSWORD="$(creds faucet)" PQX_FAUCET_WALLET=faucet
export PQX_FAUCET_PQ_WALLET="${PQX_FAUCET_PQ_WALLET-faucetpq}"
export PQX_NETWORK_NAME="${PQX_NETWORK_NAME:-pq-regtest}"
export PQX_DATA_DIR="${PQX_DATA_DIR:-/dev/shm/pq-explorer/explorer}"
export PQX_LISTEN_HOST=127.0.0.1 PQX_LISTEN_PORT="${PQX_LISTEN_PORT:-39230}"
cd "$here/.."
exec python3 -m pqexplorer
