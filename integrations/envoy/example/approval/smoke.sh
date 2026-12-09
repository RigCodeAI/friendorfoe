#!/usr/bin/env bash
# Start the approval demonstration and check, through a real Envoy, that the
# application sees no approval-route write before a person approves it.
# Needs Docker and python3.
set -euo pipefail

cd "$(dirname "$0")"
export FRIENDORFOE_DEMO_PORT="${FRIENDORFOE_DEMO_PORT:-18090}"
export FRIENDORFOE_DEMO_ORIGIN_PORT="${FRIENDORFOE_DEMO_ORIGIN_PORT:-18091}"
export DEMO_PRESENCE_CODE="${DEMO_PRESENCE_CODE:-493817}"
compose=(docker compose -p friendorfoe-envoy-approval -f docker-compose.yaml)

status=0
cleanup() {
  if [ "$status" -ne 0 ]; then
    "${compose[@]}" logs --no-color --tail 60 || true
  fi
  "${compose[@]}" down --volumes --timeout 2 >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${compose[@]}" up --build --detach --quiet-pull
python3 smoke.py "http://127.0.0.1:${FRIENDORFOE_DEMO_PORT}" \
  "http://127.0.0.1:${FRIENDORFOE_DEMO_ORIGIN_PORT}" "$DEMO_PRESENCE_CODE" || status=$?
exit "$status"
