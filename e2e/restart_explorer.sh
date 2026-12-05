#!/usr/bin/env bash
# Stops the explorer started by run_explorer.sh on this port and starts it again.
here="$(cd "$(dirname "$0")" && pwd)"
port="${PQX_LISTEN_PORT:-39230}"
pid="$(ss -ltnp 2>/dev/null | grep ":$port " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)"
[ -n "$pid" ] && kill "$pid" && sleep 1
mkdir -p /work/scratch/pq-explorer/dev
nohup "$here/run_explorer.sh" > "/work/scratch/pq-explorer/dev/explorer-$port.log" 2>&1 &
for _ in $(seq 50); do curl -s -o /dev/null "localhost:$port/health" && break; sleep 0.2; done
