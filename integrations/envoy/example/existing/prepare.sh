#!/usr/bin/env bash
# Create a standalone Compose directory. Never overwrite an existing deployment.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ $# != 3 || ! $2 =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ || ! $3 =~ ^[1-9][0-9]{0,4}$ ]] || (( $3 > 65535 )); then
  echo "usage: $0 NEW_DIRECTORY UPSTREAM_DNS_NAME PORT" >&2
  exit 2
fi
mkdir -- "$1"
out=$(cd "$1" && pwd)
docker build -t friendorfoe-envoy:local -f "$here/../../Dockerfile" "$here/../../../.."
cp "$here/compose.yaml" "$out/"
cp "$here/../starter-policy.json" "$out/policy.json"
sed "s/address: upstream, port_value: 8000/address: $2, port_value: $3/" "$here/../envoy.yaml" > "$out/envoy.yaml"
grep -Fq "address: $2, port_value: $3" "$out/envoy.yaml"
docker run --rm -v "$out/policy.json:/policy.json:ro" friendorfoe-envoy:local seal /policy.json > "$out/policy.sealed.json"
