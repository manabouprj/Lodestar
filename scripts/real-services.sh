#!/usr/bin/env bash
# Real Kafka, PostgreSQL and (if you accept its terms) Splunk Enterprise in containers, for the connector tests
# that need the real software. FICTIONAL data only; everything listens on 127.0.0.1.
#
#   eval "$(scripts/real-services.sh up)"        start, configure, print the variables the tests read
#   pytest -q tests/test_real_services.py tests/test_db_login.py
#   scripts/real-services.sh down                stop and delete the containers and generated secrets
#
# Splunk starts only when SPLUNK_START_ARGS=--accept-license is set in your shell, which accepts the Splunk
# General Terms (https://www.splunk.com/en_us/legal/splunk-general-terms.html). Read them first; without it the
# Splunk tests are skipped and the rest runs. Microsoft Sentinel has no local edition and stays on the emulator.
# Windows: run this from WSL or Git Bash with Docker Desktop.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$ROOT/deploy/compose/.real-services"
COMPOSE=(docker compose -p lodestar-real-services -f "$ROOT/deploy/compose/docker-compose.real-services.yml")
PY="${PYTHON:-python3}"

rand() { head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "${1:-32}"; }

certs() {                                       # a private CA and one server certificate for localhost
  local c="$DIR/certs" w="$DIR/work"
  [ -s "$c/ca.pem" ] && return 0
  mkdir -p "$c" "$w" && chmod 755 "$c"           # mounted into the containers, whose users are not root
  local kp; kp=$(cat "$DIR/key_password")
  # Python 3.13 verifies strictly: the CA needs key usage and the server certificate an authority key id.
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=LODESTAR test CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$w/ca.key" -out "$c/ca.pem" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout "$w/server.key" -out "$w/server.csr" 2>/dev/null
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nauthorityKeyIdentifier=keyid,issuer\nbasicConstraints=CA:FALSE\n' > "$w/ext.cnf"
  openssl x509 -req -in "$w/server.csr" -CA "$c/ca.pem" -CAkey "$w/ca.key" -CAcreateserial -CAserial "$w/ca.srl" \
    -days 30 -extfile "$w/ext.cnf" -out "$w/server.pem" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$w/server.key" -out "$w/server.pk8"
  cat "$w/server.pk8" "$w/server.pem" "$c/ca.pem" > "$c/kafka.pem"
  openssl rsa -in "$w/server.key" -aes256 -traditional -passout "pass:$kp" -out "$w/server.enc.key" 2>/dev/null
  cat "$w/server.pem" "$w/server.enc.key" "$c/ca.pem" > "$c/splunk.pem"
  chmod 644 "$c"/*.pem                           # test-only keys, deleted with the whole folder by `down`
}

secrets() {
  mkdir -p "$DIR" && chmod 700 "$DIR"
  for f in pg_password kafka_password splunk_password key_password; do
    [ -s "$DIR/$f" ] || printf 'Lt-%s' "$(rand 28)" > "$DIR/$f"
  done
}

export_env() {
  export LODESTAR_RS_CERTS="$DIR/certs" LODESTAR_RS_PG_PASSWORD="$(cat "$DIR/pg_password")"
  export LODESTAR_RS_SPLUNK_PASSWORD="$(cat "$DIR/splunk_password")" LODESTAR_RS_KEY_PASSWORD="$(cat "$DIR/key_password")"
}

splunk_wanted() { [[ "${SPLUNK_START_ARGS:-}" == *--accept-license* ]]; }

up() {
  secrets; certs; export_env
  local services=(kafka postgres)
  if splunk_wanted; then
    services+=(splunk)
  else
    echo "Splunk not started: set SPLUNK_START_ARGS=--accept-license once you have read and accepted the Splunk General Terms." >&2
  fi
  local prof=(); splunk_wanted && prof=(--profile splunk)
  "${COMPOSE[@]}" "${prof[@]}" up -d --wait --wait-timeout 900 "${services[@]}" >&2
  local kafka_c; kafka_c=$("${COMPOSE[@]}" ps -q kafka)
  PYTHONPATH="$ROOT" "$PY" "$ROOT/tests/real_services.py" kafka "$kafka_c" "$(cat "$DIR/kafka_password")" >&2
  {
    echo "export NO_PROXY=\"127.0.0.1,localhost\${NO_PROXY:+,\$NO_PROXY}\" no_proxy=\"127.0.0.1,localhost\${no_proxy:+,\$no_proxy}\""
    echo "export LODESTAR_TEST_DATABASE_ADMIN_URL='postgresql://lodestar_admin:$(cat "$DIR/pg_password")@127.0.0.1:5432/postgres?sslmode=disable'"
    echo "export LODESTAR_TEST_KAFKA_BOOTSTRAP=127.0.0.1:9092 LODESTAR_TEST_KAFKA_SASL_BOOTSTRAP=127.0.0.1:9093"
    echo "export LODESTAR_TEST_KAFKA_USER=lodestar LODESTAR_TEST_KAFKA_PASSWORD='$(cat "$DIR/kafka_password")' LODESTAR_TEST_KAFKA_CA='$DIR/certs/ca.pem'"
    if splunk_wanted; then
      local token
      token=$(NO_PROXY=127.0.0.1,localhost PYTHONPATH="$ROOT" "$PY" "$ROOT/tests/real_services.py" splunk \
              https://localhost:8089 "$(cat "$DIR/splunk_password")" "$DIR/certs/ca.pem")
      echo "export LODESTAR_TEST_SPLUNK_URL=https://localhost:8089 LODESTAR_TEST_SPLUNK_CA='$DIR/certs/ca.pem'"
      echo "export LODESTAR_TEST_SPLUNK_TOKEN='$token' LODESTAR_TEST_SPLUNK_ADMIN_PASSWORD='$(cat "$DIR/splunk_password")'"
    fi
  } > "$DIR/env.sh"
  chmod 600 "$DIR/env.sh"
  echo "real services ready: kafka :9092/:9093, postgres :5432$(splunk_wanted && echo ', splunk :8089')" >&2
  cat "$DIR/env.sh"
}

down() {
  [ -d "$DIR" ] && export_env 2>/dev/null || export LODESTAR_RS_CERTS=/tmp LODESTAR_RS_PG_PASSWORD=x LODESTAR_RS_SPLUNK_PASSWORD=x LODESTAR_RS_KEY_PASSWORD=x
  "${COMPOSE[@]}" --profile splunk down -v --remove-orphans >&2
  [ -n "$DIR" ] && [ -d "$DIR" ] && rm -rf -- "$DIR"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  env) cat "$DIR/env.sh" ;;
  *) echo "usage: $0 up|down|env" >&2; exit 2 ;;
esac
