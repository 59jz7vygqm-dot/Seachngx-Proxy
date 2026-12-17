#!/usr/bin/env sh
# Holt GET /metrics vom laufenden Stack - dieselbe Adresse, die auch
# Prometheus anspricht. Ohne Argument die ganze Ausgabe, sonst nur die
# Zeitreihen, deren Name das Argument enthaelt.
#
#   sh scripts/metrics.sh
#   sh scripts/metrics.sh requests
set -u

cd "$(dirname "$0")/.."

env_get() { [ -f .env ] && sed -n "s/^$1=//p" .env | tail -1; }
EDGE_BIND="${EDGE_BIND:-$(env_get EDGE_BIND)}"
EDGE_PORT="${EDGE_PORT:-$(env_get EDGE_PORT)}"

# 0.0.0.0 heisst "alle Interfaces" und ist keine Zieladresse.
if [ "$EDGE_BIND" = "0.0.0.0" ]; then
    EDGE_BIND=127.0.0.1
fi

URL="http://${EDGE_BIND:-127.0.0.1}:${EDGE_PORT:-8888}/metrics"

if [ "$#" -eq 0 ]; then
    exec curl -fsS "$URL"
fi

out=$(curl -fsS "$URL" | grep -iE "^(# (HELP|TYPE) )?searxproxy_[a-z_]*$1")
if [ -z "$out" ]; then
    echo "keine Zeitreihe mit '$1' gefunden" >&2
    exit 1
fi
echo "$out"
