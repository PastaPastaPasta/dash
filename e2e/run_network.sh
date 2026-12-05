#!/usr/bin/env bash
# Starts the regtest network of e2e/scenario/pqx_scenario.py in one container.
#
#   CORE_TESTS  a directory holding test/functional of Dash Core at the image's commit
#               (git archive <commit> test/functional | tar -x -C $CORE_TESTS)
#   NET_DIR     where datadirs and the control directory go (default /dev/shm/pq-explorer/net)
#   RPC_PORT    host port for node 0's RPC (default 39220), bound to 127.0.0.1
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
CORE_TESTS="${CORE_TESTS:?directory with test/functional of Dash Core}"
NET_DIR="${NET_DIR:-/dev/shm/pq-explorer/net}"
RPC_PORT="${RPC_PORT:-39220}"
NAME="${NAME:-pqx-net}"
IMAGE="${IMAGE:-pqx-regtest:local}"
PORTSEED=7
NODE0_RPC=$((21000 + (20 * PORTSEED) % 9979))

mkdir -p -m 700 "$NET_DIR"
rm -rf "$NET_DIR/run"
mkdir -p "$NET_DIR/control"
cp "$here/scenario/pqx_scenario.py" "$CORE_TESTS/test/functional/pqx_scenario.py"
cat > "$NET_DIR/config.ini" <<INI
[environment]
PACKAGE_NAME=Dash Core
SRCDIR=/core
BUILDDIR=/core
EXEEXT=
RPCAUTH=/core/share/rpcauth/rpcauth.py
[components]
ENABLE_WALLET=true
USE_SQLITE=true
USE_BDB=true
ENABLE_CLI=true
ENABLE_BITCOIND=true
INI

exec docker run -d --name "$NAME" --user "$(id -u):$(id -g)" \
  -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -e DASHD=/usr/local/bin/dashd -e DASHCLI=/usr/local/bin/dash-cli \
  -v "$NET_DIR:/data" -v "$CORE_TESTS:/core:ro" -v "$here/..:/repo:ro" \
  -p "127.0.0.1:$RPC_PORT:$NODE0_RPC" \
  "$IMAGE" nice -n 10 python3 /core/test/functional/pqx_scenario.py \
    --tmpdir /data/run --nocleanup --portseed "$PORTSEED" --descriptors \
    --timeout-factor 6 --wallclock --configfile /data/config.ini --control /data/control
