# Design and security review for 2.5 (any-cloud)

Scope: the whole repository at 2.4.0 (application, configuration, container image, Azure and AWS templates,
CI), reviewed as a software design and security architecture exercise, with the goal of running the same build
on any cloud. Everything was exercised on fictional data only; nothing was deployed to a real cloud account.

Severity reflects impact on a production deployment that follows the shipped guides.

## Findings

| ID | Severity | Finding | Status in 2.5 |
|---|---|---|---|
| H1 | High | **Azure database open to all of Azure.** PostgreSQL Flexible Server had public network access with the `AllowAzureServices` rule (0.0.0.0), which admits connections from every Azure customer's addresses, not only this deployment. The only barrier was the password. | Fixed. The template now deploys a VNet: Container Apps in a delegated subnet, PostgreSQL in its own delegated subnet with a private DNS zone, public access disabled, TLS 1.2 minimum. Existing 2.4 deployments are detected and kept public until moved ([DEPLOY_AZURE.md](DEPLOY_AZURE.md#moving-a-24-deployment-to-private-networking)). |
| H2 | High | **No brute-force protection on API keys.** `POST /login` and the `X-API-Key` header could be tried at network speed, with no lockout, rate limit or edge rule in any template. | Fixed in depth. The app locks out an address after 10 failures in 5 minutes (`lodestar/api/throttle.py`; failed sign-ins on `/login` are audited), and every template adds an edge limit: AWS WAF rate rules, Cloud Armor throttle, ingress-nginx `limit-rpm`, nginx `limit_req` in the Compose gateway. |
| M1 | Medium | **File drops and reports on ephemeral disk.** In Container Apps and Fargate, `file_drop` read `/app/data/drop` and reports went to the container's filesystem. Exports could not reach the container, and reports vanished on restart. | Fixed. New object storage layer (`lodestar/objstore.py`: `file://`, `s3://`, `az://`, `gs://`), used by `file_drop` and report publishing. Each template creates a private bucket or container with access scoped to `drops/` and `reports/`. |
| M2 | Medium | **Application connects as the database administrator** (Azure admin login, RDS master user), so a compromise of the app reaches every database on the server. | Fixed after 2.5. Every template now runs `lodestar db-migrate` as the administrator in a separate job and connects the app as `lodestar_app`, which has `SELECT`, `INSERT`, `UPDATE`, `DELETE` on the LODESTAR tables only (tested on PostgreSQL 16 with a superuser and with a non-superuser administrator, as on managed servers). See [PRODUCTION.md](PRODUCTION.md#database-logins-postgresql). |
| M3 | Medium | **No WAF in front of the AWS load balancer.** | Fixed. WAFv2 web ACL with sign-in and per-address rate limits, IP reputation, common, known-bad-input and SQL injection rule groups (`EnableWaf`, on by default). |
| M4 | Medium | **Only Azure and AWS were deployable.** No path for Google Cloud, Kubernetes or a self-hosted multi-replica setup; Vertex AI was not a provider. | Fixed. Terraform for Google Cloud (Cloud Run, Cloud SQL private IP, GCS, Secret Manager, Cloud Armor), a Helm chart for any cluster, a Compose stack with PostgreSQL, S3-compatible storage and two replicas, and `llm.provider: vertex`. |
| M5 | Medium | **`.env` inline comments became part of the value.** `KEY=value  # note` set the value to `value  # note`, which silently corrupts a secret or URL. | Fixed, and tested. |
| L1 | Low | **Secrets only as environment variables**, visible to anything that can read the process environment or the platform's app configuration. | Fixed where the platform allows: `NAME_FILE` and `LODESTAR_SECRETS_DIR` read secrets from files. Azure mounts a Key Vault secret volume, Google Cloud mounts Secret Manager files, the Helm chart mounts a Secret or CSI volume, Compose uses secrets. ECS still injects into the environment. |
| L2 | Low | **Writable root filesystem on Fargate.** | Fixed. Read-only root with a `/tmp` volume; ECS Exec (which needs a writable root) is off unless `EnableEcsExec` is set for a support session. |
| L3 | Low | **Bedrock permission on every region.** | Narrowed to the stack's region with a condition. The resource is still `*` until model ARNs are known. |
| L4 | Low | **Images deployed by mutable tag.** | Google Cloud deploys by digest; the Helm chart takes `image.digest`. ECR tags stay immutable. |
| L5 | Low | **`secure_cookies: "false"` read as true** (a string from `${...}` substitution), so sign-in failed on plain-HTTP test setups. | Fixed. |
| L6 | Low | **Report rendering crashed** when a fraud KPI was missing (a webhook or file drop without that KPI). | Fixed: missing values show as "n/a". |

## Not changed

| ID | Severity | Note |
|---|---|---|
| N1 | Low | The Content Security Policy allows `'unsafe-inline'` for scripts and styles, because the dashboard inlines both. All dynamic text is escaped. Moving to nonces is a dashboard refactor. |
| N2 | Low | Outside live mode, a missing `LODESTAR_SESSION_SECRET` falls back to a random per-process secret, so sessions do not carry across replicas. Every template sets the secret, and `doctor` checks it in live mode. |
| N3 | Info | The sign-in throttle counts per replica. With N replicas an attacker gets up to N times the limit from one address before the edge limit applies; the templates rely on the edge for the global limit. |
| N4 | Info | Storage for file drops trusts whoever can write to `drops/`. Give each exporter its own identity with write access to its own prefix only. |

## How it was verified

All on fictional data in a sandbox:

* Unit and integration tests on SQLite and PostgreSQL 16, including object storage round trips against
  S3-compatible (SeaweedFS), Azure Blob (Azurite) and GCS (fake-gcs-server) emulators.
* The Compose cloud simulation (`deploy/compose/cloud-sim.sh`): PostgreSQL, S3-compatible storage, two API
  replicas behind an nginx gateway, a scheduler, seeded exports; all 16 checks pass, including RBAC, signed
  webhooks, throttled repeated sign-ins, a read-only root and no secrets in the container environment.
* The Helm chart: `helm lint`, `helm template`, a server-side dry run and an install on a Kubernetes 1.31 API
  server with the restricted Pod Security Standard enforced. The pod spec (uid, read-only root, mounted secret
  layout) was run in Docker against PostgreSQL and S3-compatible storage.
* Templates: `cfn-lint` (AWS), `bicep build` (Azure), `terraform fmt` (Google Cloud), `bash -n` (scripts).

Not verified: deployments into real Azure, AWS or Google Cloud accounts, `terraform validate` (the provider
registry was not reachable), and the chart on AKS, EKS or GKE nodes.
