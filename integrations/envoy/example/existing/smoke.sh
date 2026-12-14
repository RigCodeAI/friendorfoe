#!/usr/bin/env bash
# Exercise the documented setup against an independently running app.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
temp=$(mktemp -d)
export APP_NETWORK="fof-existing-$$"
export FRIENDORFOE_PORT=${FRIENDORFOE_PORT:-18085}
export FRIENDORFOE_MODE=observe
compose=(docker compose -p "$APP_NETWORK" -f "$temp/proxy/compose.yaml")
cleanup() {
  if [[ -f "$temp/proxy/compose.yaml" ]]; then
    "${compose[@]}" down --timeout 2 || true
  fi
  docker rm -f "$APP_NETWORK-app" || true
  docker network rm "$APP_NETWORK" || true
  rm -rf "$temp"
}
docker network create "$APP_NETWORK"
trap cleanup EXIT
docker run --detach --network "$APP_NETWORK" --name "$APP_NETWORK-app" --network-alias inventory \
  python:3.13-alpine sh -c 'echo "THIS DOCUMENT IS CONFIDENTIAL" > /tmp/index.html && exec python -m http.server 8123 --directory /tmp'
"$here/prepare.sh" "$temp/proxy" inventory 8123
"${compose[@]}" config --quiet
"${compose[@]}" up --detach
# Docker can accept connections before Envoy is listening.
for _ in $(seq 1 60); do
  if curl --fail --silent --max-time 3 "http://127.0.0.1:$FRIENDORFOE_PORT/" > "$temp/response" &&
    grep -q 'THIS DOCUMENT IS CONFIDENTIAL' "$temp/response" &&
    "${compose[@]}" logs friendorfoe | grep 'sensitive_egress_disclosure'; then
    echo "ok    upstream response delivered and finding logged"
    exit 0
  fi
  sleep 0.5
done
"${compose[@]}" logs --tail 30
exit 1
