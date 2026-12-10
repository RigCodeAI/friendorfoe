#!/usr/bin/env bash
# Start the demonstration and check, through a real Envoy, that the sidecar
# passes, refuses and rewrites what it should. Needs Docker and curl.
set -euo pipefail

cd "$(dirname "$0")"
export FRIENDORFOE_DEMO_PORT="${FRIENDORFOE_DEMO_PORT:-18080}"
# The demonstration observes unless told otherwise; these checks need refusals.
export FRIENDORFOE_MODE=enforce
base="http://127.0.0.1:${FRIENDORFOE_DEMO_PORT}"
compose=(docker compose -p friendorfoe-envoy-smoke -f docker-compose.yaml)
failures=0

cleanup() {
  if [ "$failures" -ne 0 ]; then
    "${compose[@]}" logs --no-color --tail 60 || true
  fi
  "${compose[@]}" down --volumes --timeout 2 >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${compose[@]}" up --build --detach --quiet-pull

# Ready when a harmless request makes the whole round trip.
for _ in $(seq 1 60); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "$base/healthz" || true)" = "200" ]; then
    break
  fi
  sleep 0.5
done

# expect NAME STATUS REASON BODY-PATTERN -- CURL-ARGS...
# REASON is the x-friendorfoe-reason header ("" for none). Each scenario uses
# its own caller: a caller that trips a rule stays flagged afterwards.
expect() {
  local name=$1 status=$2 reason=$3 pattern=$4
  shift 5
  local headers body got_status got_reason
  headers=$(mktemp)
  body=$(curl -s -D "$headers" "$@")
  got_status=$(awk 'NR==1 {print $2}' "$headers")
  got_reason=$(awk 'tolower($1)=="x-friendorfoe-reason:" {print $2}' "$headers" | tr -d '\r')
  rm -f "$headers"
  if [ "$got_status" = "$status" ] && [ "$got_reason" = "$reason" ] \
    && printf '%s' "$body" | grep -Eq -- "$pattern"; then
    echo "ok    $name"
  else
    echo "FAIL  $name: status $got_status (want $status), reason '$got_reason' (want '$reason'), body: $body"
    failures=$((failures + 1))
  fi
}

expect "a read inside the caller's scope passes" 200 "" '"id": "AMBER-1"' -- \
  -H 'X-Client-Cert: CERT-AMBER-1' "$base/api/v1/units/AMBER-1/position"

expect "a read outside the caller's scope is refused" 403 resource_scope_violation '"error":"forbidden"' -- \
  -H 'X-Client-Cert: CERT-AMBER-2' "$base/api/v1/units/BIRCH-1/position"

expect "SQL injection in the query string is refused" 403 sql_injection forbidden -- \
  -H 'X-Client-Cert: CERT-BIRCH-1' "$base/api/v1/search?q=1%27+OR+%271%27%3D%271"

expect "SQL injection in a request body is refused" 403 sql_injection forbidden -- \
  -H 'X-Client-Cert: CERT-BIRCH-2' -H 'Content-Type: application/json' \
  -d "{\"q\":\"1' OR '1'='1\"}" "$base/api/v1/search"

expect "another scope's data is stopped on the way out" 403 sensitive_value_egress forbidden -- \
  -H 'X-Client-Cert: CERT-CEDAR-1' "$base/api/v1/reports/summary"

# The upstream lists one order; the caller is handed a second, a decoy that
# exists nowhere and gives away whoever asks for it later.
expect "a decoy is added to a listing" 200 "" 'ORD-1.*order_id.*ORD-|ORD-.*order_id.*ORD-1' -- \
  "$base/api/v1/orders"

decoy=$(curl -s "$base/api/v1/orders" | grep -oE 'ORD-[A-Z0-9]{8,}' | head -1 || true)
expect "asking for the decoy gives the caller away" 403 per_session_canary_tripwire forbidden -- \
  "$base/api/v1/orders/${decoy:-no-decoy-was-planted}"

# Bodies larger than Envoy's 1 MiB buffer must still get through.
big=$(mktemp)
head -c 2097152 /dev/zero > "$big"
expect "a 2 MiB upload passes" 200 "" '"received": 2097152' -- \
  -H 'X-Client-Cert: CERT-AMBER-1' -H 'Content-Type: application/octet-stream' \
  -H 'Expect:' --data-binary "@$big" "$base/api/v1/files"
rm -f "$big"

got=$(curl -s -o /dev/null -w '%{http_code} %{size_download}' \
  -H 'X-Client-Cert: CERT-AMBER-1' "$base/api/v1/files/big")
if [ "$got" = "200 2097152" ]; then
  echo "ok    a 2 MiB download passes"
else
  echo "FAIL  a 2 MiB download passes: got '$got' (want '200 2097152')"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures scenario(s) failed"
  exit 1
fi
echo "all scenarios passed"
