#!/usr/bin/env bash
# Deploy LODESTAR to Azure Container Apps. Needs: az CLI (logged in), a resource group, an image in ACR.
#   RG=rg-lodestar LOCATION=uaenorth ACR=myacr FOUNDRY=my-foundry ./deploy/azure/deploy.sh
#   Optional: ALLOWED_CIDRS=203.0.113.0/24,198.51.100.0/24 (who may reach the API)
#             STORAGE_IPS=203.0.113.10  (export servers outside Azure that write file drops)
#             PRIVATE_NETWORK=false     (keep a PostgreSQL server that was created with public access)
# Re-running keeps existing secrets in Key Vault unless ROTATE=1.
# Connector and SSO settings: copy settings.example.json to settings.json (SETTINGS=path to override).
set -euo pipefail
: "${RG:?set RG (resource group)}"
: "${ACR:?set ACR (Azure Container Registry name)}"
LOCATION="${LOCATION:-$(az group show -n "$RG" --query location -o tsv 2>/dev/null || echo uaenorth)}"
NAME="${NAME:-lodestar}"
TAG="${TAG:-2.5.0}"
PROVIDER="${LLM_PROVIDER:-$([ -n "${FOUNDRY:-}" ] && echo foundry || echo none)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

gen() { python3 -c "import secrets;print(secrets.token_urlsafe($1))"; }
kv_get() {   # reuse a secret from an earlier deployment so re-runs don't log everyone out
  local kv; kv=$(az keyvault list -g "$RG" --query "[?starts_with(name,'${NAME}kv')].name | [0]" -o tsv 2>/dev/null || true)
  [ -n "$kv" ] && [ "${ROTATE:-0}" != 1 ] && az keyvault secret show --vault-name "$kv" -n "$1" --query value -o tsv 2>/dev/null || true
}
val() { local v; v=$(kv_get "$1"); [ -n "$v" ] && echo "$v" || echo "$2"; }

az group create -n "$RG" -l "$LOCATION" -o none
# PostgreSQL network mode is fixed when the server is created: keep an existing public server as it is.
# The same holds for the Container Apps environment: VNet integration cannot be added to an existing one.
EXISTING_PG=$(az postgres flexible-server list -g "$RG" --query "[?starts_with(name,'${NAME}-pg-')].network.publicNetworkAccess | [0]" -o tsv 2>/dev/null || true)
EXISTING_ENV=$(az containerapp env show -g "$RG" -n "${NAME}-env" --query "properties.vnetConfiguration.infrastructureSubnetId || 'none'" -o tsv 2>/dev/null || true)
if [ -z "${PRIVATE_NETWORK:-}" ]; then
  if [ "$EXISTING_PG" = "Enabled" ] || [ "$EXISTING_ENV" = "none" ]; then
    PRIVATE_NETWORK=false
    echo "NOTE: this resource group has a public PostgreSQL server or an environment without a VNet (LODESTAR 2.4); keeping them. See docs/DEPLOY_AZURE.md to move to private networking."
  else
    PRIVATE_NETWORK=true
  fi
fi
echo "Building the image in $ACR (az acr build) ..."
az acr build -r "$ACR" -t "lodestar:$TAG" "$ROOT" -o none

API_KEYS=$(val api-keys "ciso:$(gen 32),analyst:$(gen 32),exec:$(gen 32)")
PARAMS=$(mktemp); trap 'rm -f "$PARAMS"' EXIT
python3 - "$PARAMS" <<PY
import json, sys
p = {k: {"value": v} for k, v in {
  "name": "$NAME", "location": "$LOCATION",
  "containerImage": "$ACR.azurecr.io/lodestar:$TAG", "acrName": "$ACR",
  "llmProvider": "$PROVIDER", "foundryResourceName": "${FOUNDRY:-}",
  "foundryResourceGroup": "${FOUNDRY_RG:-$RG}", "foundryDeployment": "${FOUNDRY_DEPLOYMENT:-claude-opus-5-5}",
  "dbAdminPassword": "$(val db-admin-password "$(val db-password "$(gen 30)")")", "apiKeys": "$API_KEYS",
  "dbAppPassword": "$(val db-app-password "$(gen 30)")",
  "webhookSecret": "$(val webhook-secret "$(gen 40)")", "sessionSecret": "$(val session-secret "$(gen 48)")",
  "metricsToken": "$(val metrics-token "$(gen 32)")", "anthropicApiKey": "${ANTHROPIC_API_KEY:-}", "customPublicUrl": "${PUBLIC_URL:-}",
  "privateNetwork": "$PRIVATE_NETWORK" == "true",
  "allowedIngressCidrs": [c for c in "${ALLOWED_CIDRS:-}".split(",") if c],
  "storageAllowedIps": [c for c in "${STORAGE_IPS:-}".split(",") if c],
}.items()}
import os
settings = os.environ.get("SETTINGS") or "$HERE/settings.json"
if os.path.exists(settings):
    extra = json.load(open(settings))
    p["extraEnv"] = {"value": extra.get("env", {})}
    p["extraSecretRefs"] = {"value": extra.get("secrets", {})}
json.dump({"\$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": p}, open(sys.argv[1], "w"))
PY
az deployment group create -g "$RG" -n lodestar -f "$HERE/main.bicep" -p "@$PARAMS" \
  --query "properties.outputs" -o json
echo
echo "API keys are in Key Vault secret 'api-keys' (az keyvault secret show --vault-name <keyVaultName> -n api-keys)."
echo "Next: docs/DEPLOY_AZURE.md, section 'After the first deployment'."
