#!/usr/bin/env bash
# LODESTAR cloud simulation - prove the cloud deployment shape on one machine with FICTIONAL data.
#   deploy/compose/cloud-sim.sh up        secrets -> build -> seed exports -> start -> smoke test
#   deploy/compose/cloud-sim.sh test      run the smoke test again against a running stack
#   deploy/compose/cloud-sim.sh down      stop and remove containers, volumes and generated secrets
set -euo pipefail
cd "$(dirname "$0")"
COMPOSE=(docker compose -f docker-compose.cloud-sim.yml)
PORT="${LODESTAR_SIM_PORT:-8080}"
BASE="http://127.0.0.1:${PORT}"

rand() { head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "${1:-48}"; }

secrets() {
  mkdir -p .secrets && chmod 700 .secrets
  [ -s .secrets/db_password ]    || rand 32 > .secrets/db_password          # lodestar_app (rows only)
  [ -s .secrets/db_admin_password ] || rand 32 > .secrets/db_admin_password  # lodestar_admin (db-migrate only)
  [ -s .secrets/session_secret ] || rand 48 > .secrets/session_secret
  [ -s .secrets/webhook_secret ] || rand 40 > .secrets/webhook_secret
  [ -s .secrets/metrics_token ]  || rand 40 > .secrets/metrics_token
  [ -s .secrets/s3_secret_key ]  || rand 40 > .secrets/s3_secret_key
  [ -s .secrets/api_keys ]       || printf 'ciso:%s,analyst:%s,exec:%s' "$(rand 40)" "$(rand 40)" "$(rand 40)" > .secrets/api_keys
  printf '{"identities":[{"name":"lodestar","credentials":[{"accessKey":"lodestar-sim","secretKey":"%s"}],"actions":["Admin","Read","List","Write","Tagging"]}]}' \
    "$(cat .secrets/s3_secret_key)" > .secrets/s3.json
  chmod 644 .secrets/*                  # read by the non-root containers through compose file secrets
}

key() { tr ',' '\n' < .secrets/api_keys | sed -n "s/^$1://p"; }

check() {                                # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then printf '  PASS  %-58s %s\n' "$1" "$3"; else printf '  FAIL  %-58s expected %s, got %s\n' "$1" "$2" "$3"; FAILED=1; fi
}

code() { curl -s -o /dev/null -w '%{http_code}' --noproxy '*' "$@"; }

smoke() {
  FAILED=0
  echo "Waiting for the first scheduled run to land in PostgreSQL..."
  for _ in $(seq 1 90); do [ "$(code "$BASE/readyz")" = 200 ] && break; sleep 2; done
  CISO=$(key ciso); EXEC=$(key exec)
  check "liveness /healthz through the gateway"             200 "$(code "$BASE/healthz")"
  check "readiness /readyz (database + fresh run)"           200 "$(code "$BASE/readyz")"
  check "API without credentials is refused"                 401 "$(code "$BASE/api/kris")"
  check "exec key reads KRIs"                                200 "$(code -H "X-API-Key: $EXEC" "$BASE/api/kris")"
  check "exec key cannot read the analyst queue (RBAC)"      403 "$(code -H "X-API-Key: $EXEC" "$BASE/api/priorities")"
  local n
  n=$(curl -s --noproxy '*' -H "X-API-Key: $CISO" "$BASE/api/priorities?horizon=today" | python3 -c 'import json,sys;print(len(json.load(sys.stdin))>0)')
  check "ciso key gets today's priorities from the S3 exports" True "$n"
  local body sig
  body='[{"finding_id":"sim-waf-1","source":"Cloudflare WAF","finding_type":"detection","title":"SQLi burst on login API","severity":"high"}]'
  sig="sha256=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$(cat .secrets/webhook_secret)" | sed 's/^.*= //')"
  check "signed webhook accepted"                            202 "$(code -X POST -H "X-Lodestar-Signature: $sig" -H 'Content-Type: application/json' --data "$body" "$BASE/api/ingest/waf")"
  check "unsigned webhook refused"                           401 "$(code -X POST -H 'X-Lodestar-Signature: sha256=00' --data "$body" "$BASE/api/ingest/waf")"
  check "metrics need the bearer token"                      401 "$(code "$BASE/metrics")"
  check "metrics with the token"                             200 "$(code -H "Authorization: Bearer $(cat .secrets/metrics_token)" "$BASE/metrics")"
  check "report rendered from PostgreSQL"                    200 "$(code -H "X-API-Key: $CISO" "$BASE/api/reports/weekly?format=md")"
  "${COMPOSE[@]}" exec -T scheduler python -m lodestar report --period weekly >/dev/null
  n=$("${COMPOSE[@]}" exec -T scheduler python -c "
import boto3,os
from lodestar.config import load_secret_files; load_secret_files()
s3=boto3.client('s3',endpoint_url=os.environ['LODESTAR_S3_ENDPOINT_URL'])
print(sum(1 for o in s3.list_objects_v2(Bucket='lodestar',Prefix='reports/').get('Contents',[]) if 'weekly' in o['Key']))")
  check "weekly report published to object storage (3 formats)" 3 "$n"
  local codes=""
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do codes="$codes $(code -X POST --data 'key=wrong-key' "$BASE/login")"; done
  case "$codes" in *429*) check "repeated bad sign-ins are throttled" 429 429 ;; *) check "repeated bad sign-ins are throttled" 429 "$codes" ;; esac
  check "API containers run as non-root uid 10001"           10001 "$("${COMPOSE[@]}" exec -T api id -u | tr -d '\r')"
  check "API root filesystem is read-only"                   ro "$("${COMPOSE[@]}" exec -T api sh -c 'touch /app/x 2>/dev/null && echo rw || echo ro' | tr -d '\r')"
  check "app logs in as lodestar_app, which cannot change the schema" 1 "$("${COMPOSE[@]}" exec -T api python -m lodestar doctor 2>/dev/null | grep -c 'database login lodestar_app has run-time rights only' | tr -d '\r' || true)"
  check "the admin password is not mounted in the API"      ro-absent "$("${COMPOSE[@]}" exec -T api sh -c 'test -e /run/secrets/db_admin_password && echo present || echo ro-absent' | tr -d '\r')"
  check "no secret in the container environment"             0 "$("${COMPOSE[@]}" exec -T api sh -c 'env | grep -c -E "^(LODESTAR_API_KEYS|LODESTAR_SESSION_SECRET|LODESTAR_DB_PASSWORD|AWS_SECRET_ACCESS_KEY)="' | tr -d '\r' || true)"
  [ "$FAILED" = 0 ] && echo "Cloud simulation: all checks passed." || { echo "Cloud simulation: some checks FAILED."; exit 1; }
}

case "${1:-up}" in
  up)
    secrets
    [ -n "${LODESTAR_SIM_SKIP_BUILD:-}" ] || docker build -t lodestar:2.5.0 ../..   # SKIP_BUILD: image already built
    "${COMPOSE[@]}" up -d --wait --wait-timeout 300 postgres s3
    "${COMPOSE[@]}" up -d
    smoke
    echo "Dashboard: $BASE  (sign in with the ciso key in deploy/compose/.secrets/api_keys)";;
  test) smoke;;
  down) "${COMPOSE[@]}" down -v --remove-orphans; rm -rf .secrets;;
  *) echo "usage: $0 up|test|down"; exit 2;;
esac
