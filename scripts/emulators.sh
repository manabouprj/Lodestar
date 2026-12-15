#!/usr/bin/env bash
# Local object-storage emulators for the any-cloud tests (no cloud account needed):
#   S3 (SeaweedFS), Azure Blob (Azurite) and Google Cloud Storage (fake-gcs-server).
#
#   eval "$(scripts/emulators.sh up)"     start them, create the test buckets, print the env for pytest
#   pytest -q tests/test_any_cloud.py
#   scripts/emulators.sh down
#
# The credentials below are the emulators' own local test values, not secrets.
set -euo pipefail
PREFIX="${EMU_PREFIX:-lodestar-emu}"
CONF="$(mktemp -d)"

env_lines() {
  cat <<'EOF'
export AWS_ACCESS_KEY_ID=lodestar-local AWS_SECRET_ACCESS_KEY=lodestar-local-secret AWS_DEFAULT_REGION=us-east-1
export LODESTAR_S3_ENDPOINT_URL=http://127.0.0.1:8333
export AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"
export STORAGE_EMULATOR_HOST=http://127.0.0.1:4443 GOOGLE_CLOUD_PROJECT=local
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}" no_proxy="127.0.0.1,localhost${no_proxy:+,$no_proxy}"
export LODESTAR_TEST_S3_URL=s3://lodestar-test/drops
export LODESTAR_TEST_AZ_URL=az://devstoreaccount1/lodestar-test/drops
export LODESTAR_TEST_GS_URL=gs://lodestar-test/drops
EOF
}

up() {
  printf '%s' '{"identities":[{"name":"lodestar","credentials":[{"accessKey":"lodestar-local","secretKey":"lodestar-local-secret"}],"actions":["Admin","Read","List","Tagging","Write"]}]}' \
    > "$CONF/s3.json"
  chmod 644 "$CONF/s3.json"
  docker run -d --rm --name "$PREFIX-s3" -p 127.0.0.1:8333:8333 -v "$CONF/s3.json:/etc/s3.json:ro" \
    chrislusf/seaweedfs:3.97 server -s3 -s3.config=/etc/s3.json -dir=/data >/dev/null
  docker run -d --rm --name "$PREFIX-az" -p 127.0.0.1:10000:10000 \
    mcr.microsoft.com/azure-storage/azurite:3.35.0 azurite-blob --blobHost 0.0.0.0 --skipApiVersionCheck --loose >/dev/null
  docker run -d --rm --name "$PREFIX-gs" -p 127.0.0.1:4443:4443 \
    fsouza/fake-gcs-server:1.52.2 -scheme http -port 4443 -public-host 127.0.0.1:4443 >/dev/null
  eval "$(env_lines)"
  python3 - <<'PY' >&2
import time
import boto3
from azure.storage.blob import BlobServiceClient
from google.auth.credentials import AnonymousCredentials
from google.cloud import storage

def retry(fn, what):
    for _ in range(60):
        try:
            return fn()
        except Exception as exc:   # the emulator is still starting
            last = exc
            time.sleep(1)
    raise SystemExit(f"{what} emulator did not start: {last}")

def s3():
    c = boto3.client("s3", endpoint_url="http://127.0.0.1:8333")
    if "lodestar-test" not in [b["Name"] for b in c.list_buckets().get("Buckets", [])]:
        c.create_bucket(Bucket="lodestar-test")

def az():
    import os
    svc = BlobServiceClient.from_connection_string(os.environ["AZURE_STORAGE_CONNECTION_STRING"])
    if not svc.get_container_client("lodestar-test").exists():
        svc.create_container("lodestar-test")

def gs():
    c = storage.Client(credentials=AnonymousCredentials(), project="local")
    if c.lookup_bucket("lodestar-test") is None:
        c.create_bucket("lodestar-test")

retry(s3, "S3"); retry(az, "Azure Blob"); retry(gs, "GCS")
print("emulators ready: s3 :8333, azure blob :10000, gcs :4443")
PY
  env_lines
}

down() { docker rm -f "$PREFIX-s3" "$PREFIX-az" "$PREFIX-gs" >/dev/null 2>&1 || true; }

case "${1:-}" in
  up) up ;;
  down) down ;;
  env) env_lines ;;
  *) echo "usage: $0 up|down|env" >&2; exit 2 ;;
esac
