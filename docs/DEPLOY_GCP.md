# Deploying LODESTAR on Google Cloud (Cloud Run + Vertex AI)

One script builds the image and applies the Terraform in `deploy/gcp`. Plan half a day for the first run,
most of it spent on the connector settings and SSO for your organisation.

```mermaid
flowchart LR
  users([Users, webhook senders]) -->|HTTPS| lb["HTTPS load balancer<br/>+ Cloud Armor"]
  lb --> api["Cloud Run service<br/>lodestar-api"]
  sch["Cloud Scheduler"] -->|every 15 min| job["Cloud Run job<br/>schedule --once"]
  api --> sql[("Cloud SQL PostgreSQL 16<br/>private IP")]
  job --> sql
  api --> gcs[("Cloud Storage<br/>drops/ reports/")]
  job --> gcs
  job -.-> vertex["Vertex AI (Claude)"]
```

The full picture is in [architecture/ARCHITECTURE_ANY_CLOUD.md](architecture/ARCHITECTURE_ANY_CLOUD.md#google-cloud).

| Resource | Purpose |
|---|---|
| VPC with private services access | Cloud SQL on a private IP; Cloud Run reaches it through direct VPC egress |
| Cloud SQL for PostgreSQL 16 | Findings history, decisions, audit log. Encrypted connections only, point-in-time recovery, optional regional HA (`db_high_availability`). |
| Cloud Storage bucket | `drops/` for file exports, `reports/` for published reports. Uniform access, public access prevention, versioning. |
| Secret Manager | API keys, session / webhook / metrics secrets, database password. Mounted into the containers as files. |
| Service accounts `<name>-app` and `<name>-scheduler` | `-app` runs both workloads: object access on the bucket, Secret Manager access, Vertex AI user when `llm_provider = "vertex"`. `-scheduler` may only start the job. No keys. |
| Cloud Run service `lodestar-api` | Dashboard, API, chat, webhooks, MCP. Scales between `api_min_instances` and `api_max_instances`. |
| Cloud Run job + Cloud Scheduler | `lodestar schedule --once` on `schedule` (default every 15 minutes) |
| HTTPS load balancer + Cloud Armor (when `domain` is set) | Managed certificate, TLS 1.2+, source allowlist, SQL injection and XSS rules, `/login` limited to 20 per minute and every address to 600 per minute |

## Before you start

* `gcloud` logged in as a project owner (or with rights to enable APIs, create the resources above and grant
  IAM roles), Terraform 1.6 or later, and Docker.
* For Claude: enable Claude in the Vertex AI Model Garden for the project. Without it, set
  `LLM_PROVIDER=none`: the brief then uses its built-in templates, and every number is the same.
* Edit `config/lodestar.production.yaml` for your organisation: `org`, `assets`, the `connectors` you use,
  `security.oidc.role_map`, and `chatops` if you use Slack or Teams. Settings that are secrets stay
  `${ENV_VAR}` references.
* Keep the Terraform state in a bucket only administrators can read (the backend block in
  `deploy/gcp/versions.tf`). The state holds the database password.

## Deploy

```bash
PROJECT=my-project REGION=europe-west2 DOMAIN=lodestar.example.com ALLOWED=203.0.113.0/24 \
./deploy/gcp/deploy.sh
```

| Variable | Effect |
|---|---|
| `DOMAIN` | Adds the load balancer, managed certificate and Cloud Armor, and limits the service to traffic from the load balancer. **Recommended for production.** Without it the API answers on its `run.app` address with no edge protection. |
| `ALLOWED` | Up to five comma-separated ranges allowed through Cloud Armor (your corporate egress). Empty allows everyone; the app still requires a key or SSO. |
| `LLM_PROVIDER` | `vertex` (default), `anthropic` with `ANTHROPIC_API_KEY`, or `none` |
| `NAME`, `TAG`, `ROTATE=1` | Resource prefix, image tag, and generating new app secrets |

The script builds the image, pushes it to Artifact Registry and pins it by digest, creates the Secret Manager
secrets, fills them with generated values (these never pass through Terraform), and applies the rest.
Re-running it is safe: it keeps the secrets that already have a value.

## After the first deployment

1. **DNS.** Point `DOMAIN` at the `load_balancer_ip` output (an A record). The managed certificate becomes
   active once DNS resolves, which can take up to an hour.
2. **Database logins.** Terraform creates `lodestar_admin` through the Cloud SQL API; its password is in a
   secret only the `<name>-migrate` service account can read. `deploy.sh` runs the `<name>-db-migrate` job
   before every rollout: it applies the schema and creates `lodestar_app` as a plain PostgreSQL role, so it is
   not a member of `cloudsqlsuperuser` and can only read and write the LODESTAR tables. The API and pipeline
   connect as `lodestar_app`. Details: [PRODUCTION.md](PRODUCTION.md#database-logins-postgresql).

   **Upgrading a 2.5 deployment** (where Terraform created `lodestar_app` and it owns the tables): Terraform now
   forgets that user without deleting it. Cloud SQL's administrator is not a superuser, so `db-migrate` may not
   be allowed to take `lodestar_app` over and will say so. In that case set `LODESTAR_DB_USER` in `extra_env`
   to a new name (for example `lodestar_rw`) and run `deploy.sh` again; then, as `lodestar_app`, run
   `REASSIGN OWNED BY lodestar_app TO lodestar_admin;` and remove the old user with
   `gcloud sql users delete lodestar_app`. This upgrade has not been run against Cloud SQL itself.
3. **SSO.** Add `https://<DOMAIN>/auth/callback` to your identity provider's app, then add the OIDC settings
   as below.
4. **API keys** for scripts: `gcloud secrets versions access latest --secret <name>-lodestar-api-keys`.
5. **Check it**: `gcloud run jobs execute <name>-pipeline --region <region> --wait`, then read the
   job's logs. The API's `/readyz` answers 200 once the database is reachable.

## Connector and SSO settings

Copy `deploy/gcp/settings.auto.tfvars.example` to `settings.auto.tfvars` (git-ignored; Terraform loads it on
every run). Plain values go in `extra_env`. Secrets are named in `extra_secrets`: each gets a Secret Manager
secret, mounted as a file, and you add its value yourself:

```bash
cp deploy/gcp/settings.auto.tfvars.example deploy/gcp/settings.auto.tfvars   # then fill in your ids
PROJECT=my-project ./deploy/gcp/deploy.sh                                     # creates the new secrets
printf '%s' '<secret>' | gcloud secrets versions add lodestar-oidc-client-secret --data-file=- --project my-project
PROJECT=my-project ./deploy/gcp/deploy.sh                                     # mounts them
```

A secret without a version stops the deployment, so add every value before the second run.

## Claude on Vertex AI

* The containers call Vertex AI with the service account's token (`ANTHROPIC_VERTEX_PROJECT_ID`,
  `CLOUD_ML_REGION`). There is no API key.
* `vertex_region` defaults to `global`; set a region if your data residency rules require one.
* The model writes only the narrative around scored data. Numbers it writes that are not in the data are
  discarded, and a refusal or an outage falls back to the templates.

## File drops and published reports

`file_drop` connectors read the newest export under `gs://<bucket>/drops/<domain>/`. Give each export job its
own service account with `roles/storage.objectCreator` on the bucket:

```bash
gcloud storage cp accounts.json gs://<bucket>/drops/pam/accounts-$(date +%F).json
```

Reports are written to `/tmp/reports` and published to `gs://<bucket>/reports/<org>/`. They are also kept in
the database and served by the API.

## What Terraform does not do

* It does not create a Cloud Armor policy without `DOMAIN`, because a `run.app` address cannot have one.
* It does not configure alerting. Create log-based alerts on `severity>=ERROR` for both workloads, and an
  uptime check on `https://<DOMAIN>/healthz`.
