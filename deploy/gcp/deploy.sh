#!/usr/bin/env bash
# Deploy LODESTAR to Google Cloud: Cloud Run + Cloud Run job on Cloud Scheduler + Cloud SQL (private IP)
# + Cloud Storage + Secret Manager + Vertex AI. Needs: gcloud (logged in), terraform >= 1.6, docker.
#   PROJECT=my-project REGION=europe-west2 [DOMAIN=lodestar.example.com] [ALLOWED=203.0.113.0/24] ./deploy/gcp/deploy.sh
# Re-running keeps the generated secrets unless ROTATE=1. Secret values never pass through Terraform state,
# except the two database passwords, so keep the state in an access-controlled bucket (see versions.tf).
set -euo pipefail
: "${PROJECT:?set PROJECT}"; REGION="${REGION:-europe-west2}"
NAME="${NAME:-lodestar}"; TAG="${TAG:-2.5.0}"; PROVIDER="${LLM_PROVIDER:-vertex}"
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
REPO="$REGION-docker.pkg.dev/$PROJECT/$NAME/lodestar"

# 1. image, pinned by digest
gcloud services enable artifactregistry.googleapis.com --project "$PROJECT" >/dev/null
gcloud artifacts repositories describe "$NAME" --location "$REGION" --project "$PROJECT" >/dev/null 2>&1 || \
  gcloud artifacts repositories create "$NAME" --repository-format docker --location "$REGION" --project "$PROJECT"
gcloud auth configure-docker "$REGION-docker.pkg.dev" --quiet >/dev/null
docker build --platform linux/amd64 -t "$REPO:$TAG" "$ROOT" && docker push "$REPO:$TAG"
DIGEST=$(gcloud artifacts docker images describe "$REPO:$TAG" --format 'value(image_summary.digest)')
IMAGE="$REPO@$DIGEST"

TF=(terraform -chdir="$HERE")
VARS=(-var "project_id=$PROJECT" -var "region=$REGION" -var "name=$NAME" -var "image=$IMAGE"
      -var "llm_provider=$PROVIDER" -var "domain=${DOMAIN:-}")
[ -n "${ALLOWED:-}" ] && VARS+=(-var "allowed_source_ranges=[\"${ALLOWED//,/\",\"}\"]")
"${TF[@]}" init -input=false

# 2. secret containers first, then their values (generated here, never in Terraform state)
"${TF[@]}" apply -input=false -auto-approve "${VARS[@]}" -target=google_secret_manager_secret.app
gen() { python3 -c "import secrets;print(secrets.token_urlsafe($1))"; }
put() {  # put SECRET_ENV_NAME VALUE  (skips secrets that already have a value unless ROTATE=1)
  local id; id=$(echo "$NAME-$1" | tr '[:upper:]_' '[:lower:]-')
  if [ "${ROTATE:-0}" != 1 ] && gcloud secrets versions access latest --secret "$id" --project "$PROJECT" >/dev/null 2>&1; then return; fi
  printf '%s' "$2" | gcloud secrets versions add "$id" --data-file=- --project "$PROJECT" >/dev/null
}
put LODESTAR_API_KEYS "ciso:$(gen 32),analyst:$(gen 32),exec:$(gen 32)"
put LODESTAR_SESSION_SECRET "$(gen 48)"
put LODESTAR_WEBHOOK_SECRET "$(gen 40)"
put LODESTAR_METRICS_TOKEN "$(gen 32)"
[ "$PROVIDER" = anthropic ] && put ANTHROPIC_API_KEY "${ANTHROPIC_API_KEY:?set ANTHROPIC_API_KEY}"

# 3. the database first: schema and the lodestar_app login, as the administrator (before the new image serves)
"${TF[@]}" apply -input=false -auto-approve "${VARS[@]}" -target=google_cloud_run_v2_job.migrate
gcloud run jobs execute "$NAME-db-migrate" --region "$REGION" --project "$PROJECT" --wait

# 4. everything else
"${TF[@]}" apply -input=false -auto-approve "${VARS[@]}"
"${TF[@]}" output
echo "API keys: gcloud secrets versions access latest --secret $NAME-lodestar-api-keys --project $PROJECT"
echo "Next: docs/DEPLOY_GCP.md, section 'After the first deployment'."
