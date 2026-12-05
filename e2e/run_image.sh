#!/usr/bin/env bash
# Runs the container image against node 0 of the regtest network, as an operator would run it
# next to a dashd: passwords from files, data on a volume, behind one reverse proxy.
set -euo pipefail
NET_DIR="${NET_DIR:-/dev/shm/pq-explorer/net}"
IMAGE="${IMAGE:-pq-explorer:dev}"
PORT="${PQX_LISTEN_PORT:-39232}"
secrets="$NET_DIR/explorer-secrets"
mkdir -p -m 700 "$secrets"
for user in explorer faucet; do
  python3 -c "import json,sys;print(json.load(open('$NET_DIR/control/creds.json'))['users'][sys.argv[1]])" "$user" > "$secrets/$user"
done
chmod 755 "$secrets"; chmod 644 "$secrets"/*
docker rm -f pqx-explorer >/dev/null 2>&1 || true
exec docker run -d --name pqx-explorer --network host --read-only --tmpfs /data:uid=10001,gid=10001 \
  -v "$secrets:/run/secrets:ro" \
  -e PQX_RPC_URL="http://127.0.0.1:${RPC_PORT:-39220}" -e PQX_RPC_USER=explorer -e PQX_RPC_PASSWORD_FILE=/run/secrets/explorer \
  -e PQX_FAUCET_RPC_URL="http://127.0.0.1:${RPC_PORT:-39220}" -e PQX_FAUCET_RPC_USER=faucet -e PQX_FAUCET_RPC_PASSWORD_FILE=/run/secrets/faucet \
  -e PQX_FAUCET_WALLET=faucet -e PQX_FAUCET_PQ_WALLET=faucetpq -e PQX_FAUCET_DAILY_CAP=4 \
  -e PQX_NETWORK_NAME=pq-regtest -e PQX_PROXY_HOPS=1 -e PQX_LISTEN_HOST=127.0.0.1 -e PQX_LISTEN_PORT="$PORT" \
  "$IMAGE"
