#!/usr/bin/env bash
# The explorer and the faucet on a plain node of their own, laid out as they are deployed:
#   - a node from the devnet's image with the network's consensus options (here <control>/network.conf,
#     on a devnet the parameters copied from one of its nodes), -txindex=1, one connection to node 0,
#     RPC on 127.0.0.1 only with the two users that node-config makes;
#   - the faucet's wallet on that node, funded by one payment from node 0's wallet;
#   - the explorer image on the host's network, talking to that node only.
# Run it as root while the network of run_network.sh (NETWORK=host) holds.
#
#   NODE_IMAGE      the devnet's image
#   EXPLORER_IMAGE  the explorer's image (docker build -t pq-explorer:dev .)
#   NODE_RPC        the plain node's RPC port on 127.0.0.1 (default 39270)
#   LISTEN_HOST, PORT  where the explorer listens (default 127.0.0.1:8080)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export NET_DIR="${NET_DIR:-/dev/shm/pq-explorer/net}"
NODE_IMAGE="${NODE_IMAGE:-dashpay/dashd:24.1.0-devpr8310.6e96d22a-nonguix@sha256:c72278f7d945ee2be4c698bd385b4b28b6ec9877cc6bed11fa29a6759733b0f4}"
EXPLORER_IMAGE="${EXPLORER_IMAGE:-pq-explorer:dev}"
NODE_RPC="${NODE_RPC:-39270}"
LISTEN_HOST="${LISTEN_HOST:-127.0.0.1}"
PORT="${PORT:-8080}"
dir="$NET_DIR/plain"
state() { python3 "$here/ctl.py" state | python3 -c "import json,sys;print(json.load(sys.stdin)$1)"; }

mkdir -p "$dir/data"
install -d -m 700 -o 10001 -g 10001 "$dir/secrets"
users="$(docker run --rm -v "$dir/secrets:/out" "$EXPLORER_IMAGE" node-config /out)"
{
  echo "regtest=1"
  echo "[regtest]"
  cat "$NET_DIR/control/network.conf"
  printf '%s\n' server=1 txindex=1 listen=0 "connect=127.0.0.1:$(state '["p2p_port"]')" rpcbind=127.0.0.1 rpcallowip=127.0.0.1 "rpcport=$NODE_RPC"
  echo "$users"
} > "$dir/dash.conf"
chown -R 1000:1000 "$dir/data"
docker run -d --name pqx-plain --restart unless-stopped --network host \
  -v "$dir/data:/home/dash/.dashcore" -v "$dir/dash.conf:/etc/dash/dash.conf:ro" \
  "$NODE_IMAGE" dashd -conf=/etc/dash/dash.conf -datadir=/home/dash/.dashcore >/dev/null
cli() { docker exec pqx-plain dash-cli -conf=/etc/dash/dash.conf -datadir=/home/dash/.dashcore "$@"; }

for _ in $(seq 300); do
  [ "$(cli getblockcount 2>/dev/null)" = "$(state '["height"]')" ] && break
  sleep 1
done
[ "$(cli getblockcount)" = "$(state '["height"]')" ] || { echo "the plain node did not reach node 0's tip" >&2; exit 1; }
cli -named createwallet wallet_name=faucet load_on_startup=true >/dev/null
address="$(cli -rpcwallet=faucet getnewaddress)"
python3 "$here/ctl.py" send address="$address" amount=1000 >/dev/null
python3 "$here/ctl.py" mine_tx >/dev/null
for _ in $(seq 120); do
  [ "$(cli -rpcwallet=faucet getbalances | python3 -c 'import json,sys;print(json.load(sys.stdin)["mine"]["trusted"])')" = 1000.0 ] && break
  sleep 1
done

docker run -d --name pqx-explorer --restart unless-stopped \
  --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v pqx-plain-explorer:/data -v "$dir/secrets:/run/secrets:ro" \
  -e PQX_LISTEN_HOST="$LISTEN_HOST" -e PQX_LISTEN_PORT="$PORT" \
  -e PQX_RPC_URL="http://127.0.0.1:$NODE_RPC" -e PQX_RPC_USER=explorer -e PQX_RPC_PASSWORD_FILE=/run/secrets/explorer \
  -e PQX_FAUCET_RPC_URL="http://127.0.0.1:$NODE_RPC" -e PQX_FAUCET_RPC_USER=faucet -e PQX_FAUCET_RPC_PASSWORD_FILE=/run/secrets/faucet \
  -e PQX_FAUCET_WALLET=faucet -e PQX_NETWORK_NAME=devnet-test -e PQX_PROXY_HOPS=0 \
  "$EXPLORER_IMAGE" >/dev/null
echo "plain node: RPC 127.0.0.1:$NODE_RPC, faucet $address; explorer on $LISTEN_HOST:$PORT"
