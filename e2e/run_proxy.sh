#!/usr/bin/env bash
# One reverse proxy in front of an explorer, as an operator puts it: nginx, which appends the
# address of each connection to X-Forwarded-For. The explorer behind it runs with PQX_PROXY_HOPS=1.
#
#   UPSTREAM    the explorer (default 127.0.0.1:39262)
#   PROXY_PORT  where the proxy listens on 127.0.0.1 (default 39263)
set -euo pipefail
NET_DIR="${NET_DIR:-/dev/shm/pq-explorer/net}"
UPSTREAM="${UPSTREAM:-127.0.0.1:39262}"
PROXY_PORT="${PROXY_PORT:-39263}"
NAME="${NAME:-pqx-proxy}"
cat > "$NET_DIR/nginx.conf" <<CONF
server {
  listen 127.0.0.1:$PROXY_PORT;
  location / {
    proxy_pass http://$UPSTREAM;
    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto \$scheme;
  }
}
CONF
exec docker run -d --name "$NAME" --network host -v "$NET_DIR/nginx.conf:/etc/nginx/conf.d/default.conf:ro" nginx:1.30.6-alpine
