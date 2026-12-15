#!/usr/bin/env bash
# Deploy LODESTAR to AWS ECS Fargate. Needs: aws CLI v2 (logged in), docker, an existing VPC.
#   AWS_REGION=me-central-1 VPC=vpc-... PUBLIC_SUBNETS=subnet-a,subnet-b PRIVATE_SUBNETS=subnet-c,subnet-d \
#   CERT_ARN=arn:aws:acm:... PUBLIC_URL=https://lodestar.example.com ./deploy/aws/deploy.sh
#   Optional: ALLOWED_CIDR=203.0.113.0/24  ENABLE_WAF=false  ECS_EXEC=true (for a support session; makes the root filesystem writable)
# Re-running keeps the generated secrets unless ROTATE=1.
set -euo pipefail
: "${AWS_REGION:?set AWS_REGION}"; : "${VPC:?set VPC}"; : "${PUBLIC_SUBNETS:?}"; : "${PRIVATE_SUBNETS:?}"
: "${CERT_ARN:?set CERT_ARN (ACM certificate for PUBLIC_URL)}"; : "${PUBLIC_URL:?set PUBLIC_URL}"
NAME="${NAME:-lodestar}"; TAG="${TAG:-2.5.0}"; PROVIDER="${LLM_PROVIDER:-bedrock}"
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
export AWS_REGION AWS_DEFAULT_REGION="$AWS_REGION"
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
REPO="$ACCOUNT.dkr.ecr.$AWS_REGION.amazonaws.com/$NAME"

# 1. image
aws ecr describe-repositories --repository-names "$NAME" >/dev/null 2>&1 || \
  aws ecr create-repository --repository-name "$NAME" --image-scanning-configuration scanOnPush=true \
    --image-tag-mutability IMMUTABLE >/dev/null
aws ecr get-login-password | docker login --username AWS --password-stdin "${REPO%%/*}"
if ! aws ecr describe-images --repository-name "$NAME" --image-ids imageTag="$TAG" >/dev/null 2>&1; then
  docker build --platform linux/amd64 -t "$REPO:$TAG" "$ROOT" && docker push "$REPO:$TAG"
fi

# 2. application secrets (JSON) in Secrets Manager
SECRET_NAME="$NAME/app"
gen() { python3 -c "import secrets;print(secrets.token_urlsafe($1))"; }
EXISTING=$(aws secretsmanager get-secret-value --secret-id "$SECRET_NAME" --query SecretString --output text 2>/dev/null || true)
NEW=$(EXISTING="$EXISTING" ROTATE="${ROTATE:-0}" ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:-}" python3 - <<'PY'
import json, os, secrets
old = {} if os.environ["ROTATE"] == "1" else json.loads(os.environ["EXISTING"] or "{}")
g = lambda n: secrets.token_urlsafe(n)
out = {
  "api_keys": old.get("api_keys") or f"ciso:{g(32)},analyst:{g(32)},exec:{g(32)}",
  "webhook_secret": old.get("webhook_secret") or g(40),
  "session_secret": old.get("session_secret") or g(48),
  "metrics_token": old.get("metrics_token") or g(32),
  # the application's own database login (lodestar_app, rows only); db-migrate sets it on every task start
  "db_password": old.get("db_password") or g(32),
  # read only when llm provider is anthropic; ECS needs the key to exist
  "anthropic_api_key": os.environ["ANTHROPIC_API_KEY"] or old.get("anthropic_api_key") or "unused",
}
print(json.dumps(out))
PY
)
if [ -z "$EXISTING" ]; then
  SECRET_ARN=$(aws secretsmanager create-secret --name "$SECRET_NAME" --secret-string "$NEW" --query ARN --output text)
else
  aws secretsmanager put-secret-value --secret-id "$SECRET_NAME" --secret-string "$NEW" >/dev/null
  SECRET_ARN=$(aws secretsmanager describe-secret --secret-id "$SECRET_NAME" --query ARN --output text)
fi

# 3. stack
aws cloudformation deploy --stack-name "$NAME" --template-file "$HERE/lodestar.yaml" \
  --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --parameter-overrides \
  Name="$NAME" ContainerImage="$REPO:$TAG" VpcId="$VPC" PublicSubnetIds="$PUBLIC_SUBNETS" \
  PrivateSubnetIds="$PRIVATE_SUBNETS" CertificateArn="$CERT_ARN" PublicUrl="$PUBLIC_URL" \
  AppSecretArn="$SECRET_ARN" LlmProvider="$PROVIDER" AssignPublicIp="${ASSIGN_PUBLIC_IP:-DISABLED}" \
  AllowedCidr="${ALLOWED_CIDR:-0.0.0.0/0}" EnableWaf="${ENABLE_WAF:-true}" EnableEcsExec="${ECS_EXEC:-false}"
aws cloudformation describe-stacks --stack-name "$NAME" --query "Stacks[0].Outputs" --output table
echo "API keys: aws secretsmanager get-secret-value --secret-id $SECRET_NAME --query SecretString --output text"
echo "Next: docs/DEPLOY_AWS.md, section 'After the first deployment'."
