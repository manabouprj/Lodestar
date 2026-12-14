# Deploying LODESTAR on Azure (Container Apps + Azure AI Foundry)

One script deploys the whole stack into a resource group. Plan half a day for the first run,
most of it spent on the connector settings and SSO for your organisation.

```
 users ──HTTPS──► Container Apps ingress ──► lodestar-api (1-2 replicas, :8080)
                                                  │            │
          Key Vault (secrets) ◄── managed identity ┤            ├──► Azure AI Foundry (Claude, Entra ID)
                                                  ▼            │
                  PostgreSQL Flexible Server ◄── lodestar-scheduler (exactly 1) ──► SIEM / vendor APIs
```

| Resource | Purpose |
|---|---|
| User-assigned managed identity | Pulls the image from ACR, reads Key Vault, calls Claude on Foundry. No keys in the apps. |
| Key Vault (RBAC, purge protection) | API keys, webhook / session / metrics secrets, database password |
| PostgreSQL Flexible Server 16 | Findings history, decisions, audit log. 14-day point-in-time restore. |
| Container Apps `lodestar-api` | Dashboard, API, chat, webhooks, MCP. Health probes on `/healthz`. |
| Container Apps `lodestar-scheduler` | Pipeline every 15 minutes, reports, chat brief, ingestion alerts |
| Log Analytics | Container logs (JSON lines) for 90 days |

## Before you start

* `az` CLI, logged in with rights to create resources and role assignments in the resource group
  (Owner, or Contributor plus User Access Administrator).
* An Azure Container Registry (`az acr create -g <rg> -n <acr> --sku Basic`).
* For Claude: an Azure AI Foundry resource with a Claude deployment. Note the resource name (the
  `<resource>` in `<resource>.services.ai.azure.com`) and the deployment name. Without one, set
  `LLM_PROVIDER=none`: the brief then uses its built-in templates, and every number is the same.
* Edit `config/lodestar.production.yaml` for your organisation: `org`, `assets`, the `connectors`
  you use, `security.oidc.role_map`, and `chatops` if you use Slack or Teams. Settings that are
  secrets stay `${ENV_VAR}` references (see "Connector secrets" below).

## Deploy

```bash
RG=rg-lodestar LOCATION=uaenorth ACR=myacr \
FOUNDRY=my-foundry-resource FOUNDRY_DEPLOYMENT=claude-opus-5-5 \
./deploy/azure/deploy.sh
```

Optional: `PUBLIC_URL` (your custom domain), `FOUNDRY_RG` (when the Foundry resource is in another resource group), `NAME`, `TAG`,
`LLM_PROVIDER=anthropic` with `ANTHROPIC_API_KEY`, `ROTATE=1` to generate new secrets.

The script builds the image in ACR (`az acr build`, no local Docker needed), generates the secrets,
and deploys `deploy/azure/main.bicep`. Re-running it is safe: it reuses the secrets already in
Key Vault, so sessions and API keys keep working.

The outputs show the URL, the OIDC redirect URI, the Key Vault name and the database host.

## After the first deployment

1. **SSO.** In your Entra app registration add the redirect URI from the output
   (`https://lodestar-api.<env>.<region>.azurecontainerapps.io/auth/callback`, or your custom domain),
   then add `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` to `settings.json` (below) and
   run the script again.
2. **Custom domain** (recommended): `az containerapp hostname add` and `bind` with a managed
   certificate, then run the script again with `PUBLIC_URL=https://lodestar.example.com`.
3. **API keys** for scripts: `az keyvault secret show --vault-name <kv> -n api-keys`.
4. **Check it**: `az containerapp exec -g <rg> -n lodestar-api --command "python -m lodestar doctor"`.
   The `llm` line confirms the Foundry identity, `store` the database.
5. **First run** without waiting for the scheduler:
   `az containerapp exec -g <rg> -n lodestar-scheduler --command "python -m lodestar run"`.

## Connector and SSO settings

Settings outside the template go in `deploy/azure/settings.json` (start from
`settings.example.json`; the file is git-ignored). Plain values go under `env`. Secrets go into
Key Vault first, and `secrets` maps each variable to its Key Vault secret name:

```bash
az keyvault secret set --vault-name <kv> -n az-client-secret --value '<secret>'
az keyvault secret set --vault-name <kv> -n oidc-client-secret --value '<secret>'
cp deploy/azure/settings.example.json deploy/azure/settings.json   # then fill in your ids
RG=rg-lodestar ACR=myacr FOUNDRY=my-foundry-resource ./deploy/azure/deploy.sh
```

Every deployment applies the whole file, so settings never drift from what is in it. Do not set
variables with `az containerapp update`: the next deployment replaces them.

## Claude on Azure AI Foundry

* The apps call `https://<resource>.services.ai.azure.com/anthropic/v1/messages` with an Entra ID
  token from the managed identity (`AZURE_CLIENT_ID` is set for you). There is no API key.
* The template grants the identity the **Cognitive Services User** role on the Foundry resource.
  If your organisation uses a different inference role, pass its id as `foundryRoleDefinitionId`.
* `LODESTAR_LLM_MODEL` is the Foundry **deployment name**, not the model id.
* To use a Foundry key instead of the identity: store it in Key Vault, expose it as
  `ANTHROPIC_FOUNDRY_API_KEY`, and set `llm.foundry.auth: api_key`.
* The model writes only the narrative around scored data. Numbers it writes that are not in the
  data are discarded, and a refusal or an outage falls back to the templates.

## Hardening options

* **Private networking.** The database accepts connections from Azure services only. For a private
  endpoint, deploy the Container Apps environment into a VNet and the server with private access
  (delegated subnet), then remove the `AllowAzureServices` firewall rule.
* **Ingress restrictions.** `az containerapp ingress access-restriction set` to allow only your
  corporate egress ranges, or front the API with Azure Front Door + WAF.
* **Database HA.** Set `highAvailability.mode: ZoneRedundant` and a General Purpose SKU.
* **Replicas.** `apiMaxReplicas` up to 5. Sessions are signed cookies, so any replica serves any
  user. Slack event retries are de-duplicated per replica.

## Files the cloud cannot see

`file_drop` connectors read from `/app/data/drop`, which is not persistent in Container Apps.
Mount an Azure Files share at that path (`az containerapp env storage set`, then a volume mount on
the scheduler), or use a SIEM / API connector instead. Reports written by the scheduler are also
kept in the database and served by the API, so they need no share.
