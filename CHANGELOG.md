# Changelog

All notable changes to LODESTAR. Versions follow [semantic versioning](https://semver.org/); each release is a
tag on `main`.

## Unreleased

Workflow automation: work moves from intake to the board without anyone pushing it. Design and operations in
`docs/AUTOMATION.md`; the end-to-end flow is in the README.

### Added: workflow automation

* **`lodestar/automation.py`**: events (`run.completed`, `decision.raised`, `decision.overdue`,
  `decision.decided`, `decision.cleared`, `attack_path.new`, `finding.new_today`, `source.alerting`,
  `source.recovered`, `ingest.received`, `schedule.*`, `run.failed`, `workflow.dead_letter`), declarative
  workflows (`on`, `when`, `steps`) and an allow-list of steps (`notify`, `webhook`, `ticket`,
  `alert_decision`, `brief`, `escalate`, `ingestion_alerts`, `reports`, `run_pipeline`, `audit`).
* **Durable queue** `automation_jobs` (schema version 4, SQLite and PostgreSQL): idempotent job ids from the
  event key, ordered steps with outputs passed on, exponential back-off, dead letter, recovery of stuck jobs.
* **Built-in workflows**: the scheduler's alerts, escalations, brief and reports, plus overdue-decision
  notices, verdict notices, retry of an approved decision's failed ITSM hand-off, cleared-risk notices,
  failed-run and dead-letter alerts, and an immediate run after an urgent webhook push.
* `automation:` in `lodestar.yaml` (enable, retries, urgent intake domains, `disable`, custom `workflows`);
  `lodestar automation list|status|drain|retry`; `GET /api/automation`, `POST /api/automation/jobs/{id}/retry`;
  `lodestar validate` checks workflows; `schedule --poll-seconds`.

### Changed: workflow automation

* `lodestar schedule` is the automation worker: post-run follow-ups and calendar jobs moved from hard-coded
  in-memory logic to workflows. The daily brief and reports no longer repeat after a scheduler restart or
  under `schedule --once` (cron), because their keys are the date.
* Every stored run queues its events (CLI, API and scheduler alike); recorded verdicts and webhook pushes
  queue events for the worker. Nightly maintenance prunes finished jobs (`ops.retention.automation_days`).

Large SIEMs: LODESTAR takes alerts, incidents and summaries; the raw logs stay in the SIEM.
Design and operations in `docs/SIEM_AT_SCALE.md`.

### Added

* **SIEM alert-intake adapters**: `sentinel_alerts` (grouped `SecurityAlert` or open `SecurityIncident`
  through the Azure Monitor Logs query API) and `splunk_alerts` (grouped ES notables through the REST export).
  The SIEM groups alerts by rule, asset and user and returns at most `max_groups + 1` rows; a capped or
  `PartialError` reply marks the pull incomplete so the lifecycle resolves nothing. A summary query per run
  adds SIEM health KPIs (ingest, alerts, open incidents, silent sources).
* **`siem_queue` adapter**: reads alerts the SIEM pushes to Kafka, Azure Event Hubs (Kafka endpoint), Amazon
  Kinesis or object storage, incrementally, keeping its own position, carrying open groups between runs,
  dropping re-deliveries and closing groups quiet for `window_hours`. Measures queue lag.
* **`lodestar/siem/`**: OCSF 1.3 mapping (Detection Finding, Incident Finding), allow-list privacy filter
  with keyed pseudonymisation of users, de-duplication and grouping, budget ranking, intake statistics.
  Raw log records are refused.
* **Ingestion health** `intake` check and `max_lag_messages` / `max_lag_minutes` expectations; MCP tool
  `get_siem_intake`; CLI `lodestar siem-simulate` to size the intake on synthetic data.
* **Diagrams** `docs/architecture/siem-hld.png` and `siem-flow.png`.
* Optional extra `siem` (`confluent-kafka`, `boto3`).

* **Limited database login by default.** `lodestar db-migrate` applies the schema as the administrator and
  gives the application login (`lodestar_app`) `SELECT`, `INSERT`, `UPDATE`, `DELETE` only. The Compose cloud
  simulation, Helm chart and the Azure, AWS and Google Cloud templates run it as a separate job before the app
  starts, and only that job gets the administrator password. The app refuses to start on an older schema, and
  `lodestar doctor` reports the login's rights. Replaces `deploy/sql/least-privilege.sql`.
  `LODESTAR_DB_USER` now defaults to `lodestar_app` (was `lodestar`) when the URL is built from parts.
* **Real-service tests** (`scripts/real-services.sh`, `tests/test_real_services.py`): Kafka with SASL_SSL and
  ACLs, PostgreSQL 16, and Splunk Enterprise standing in for Splunk ES, in containers with synthetic data. CI runs
  Kafka and PostgreSQL; Splunk runs only where its General Terms have been accepted. CI also runs the cloud
  simulation.

### Changed

* Object storage listing can recurse into dated folders (`y=/m=/d=/h=`); local keys are relative paths.
* The Entra token helper accepts a sovereign-cloud `authority`.

### Fixed

* `siem_queue` on a real Kafka broker stopped at the first empty poll instead of reading to the end of each
  partition, and failed when the login had no consumer-group ACL (LODESTAR commits no offsets, so it needs none).
* `siem_queue` retries Kafka offset lookups a few times when the broker connection drops for a moment, instead of
  failing the run.
* `splunk_alerts` now reports Splunk's reason when a search is refused (HTTP 400), such as a missing macro.
* `lodestar doctor` crashed in live mode when the CMDB had crown-jewel assets.

## 2.5.0 - 2026-12-15

Runs on any cloud. Findings of the design and security review are in `docs/SECURITY_REVIEW_2.5.md`.

### Added

* **Object storage for file drops and reports** (`lodestar/objstore.py`): `file://`, `s3://` (and any
  S3-compatible store with `LODESTAR_S3_ENDPOINT_URL`), `az://` and `gs://`, signed in with the platform's
  workload identity. `file_drop` sources read `LODESTAR_DROP_URL`; reports are copied to
  `LODESTAR_REPORTS_URL` (`reporting.publish_url`), so stateless containers keep them.
* **Secrets from files**: `NAME_FILE=/path`, or every file in `LODESTAR_SECRETS_DIR` (Kubernetes Secret and
  CSI volumes, Container Apps secret volumes, Cloud Run secret mounts, Compose secrets).
* **Google Cloud** (`deploy/gcp`, Terraform): Cloud Run service and a scheduled Cloud Run job, Cloud SQL on
  a private IP, Cloud Storage, Secret Manager, optional HTTPS load balancer with Cloud Armor.
  Guide: `docs/DEPLOY_GCP.md`.
* **Helm chart for any Kubernetes** (`deploy/kubernetes/helm/lodestar`) with values for AKS, EKS, GKE and
  on-premises clusters; passes the restricted Pod Security Standard. Guide: `docs/DEPLOY_KUBERNETES.md`.
* **Claude on Google Vertex AI** (`llm.provider: vertex`).
* **Sign-in throttling**: an address is locked out after `LODESTAR_AUTH_MAX_FAILURES` (10) failed key
  attempts in `LODESTAR_AUTH_WINDOW_SECONDS` (300); failed sign-ins are audited.
* **Cloud simulation** (`deploy/compose/cloud-sim.sh`): PostgreSQL, S3-compatible storage and two API
  replicas behind a rate-limiting gateway on one machine, with a 16-point smoke test.
* `lodestar seed-drops` writes a fictional organisation's exports to any drop location.
* `deploy/sql/least-privilege.sql` creates a database login that owns only the LODESTAR schema.
* Architecture: high- and low-level designs with Azure and AWS icons, Google Cloud, Kubernetes and flow
  diagrams in `docs/architecture/ARCHITECTURE_ANY_CLOUD.md` (pictures redrawn with `docs/architecture/draw.py`).

### Changed

* **Azure**: Container Apps and PostgreSQL now run in a VNet, the database has no public endpoint and
  requires TLS 1.2, a storage account holds drops and reports, secrets are mounted as files, and
  `ALLOWED_CIDRS` / `STORAGE_IPS` restrict who reaches the API and the storage. Existing 2.4 deployments are
  detected and kept on public networking until moved (see `docs/DEPLOY_AZURE.md`).
* **AWS**: AWS WAF on the load balancer (`EnableWaf`), an S3 bucket for drops and reports, a read-only root
  filesystem (ECS Exec only with `EnableEcsExec`), and the Bedrock permission limited to the stack's region.
* Reports are written to `LODESTAR_REPORTS_DIR` (`/tmp/reports` in the cloud templates).

### Fixed

* **The Azure database accepted connections from any Azure customer's addresses** (the
  `AllowAzureServices` rule), protected only by its password.
* **API keys could be guessed at network speed**: no lockout or rate limit anywhere.
* File drops and reports in the cloud templates lived on the container's disk, which exporters cannot reach
  and restarts erase.
* `.env` values kept inline comments (`KEY=value  # note` gave `value  # note`).
* `security.secure_cookies: "false"` from an environment variable was read as true.
* Reports failed to render when a fraud KPI was missing.

## 2.4.0 - 2026-12-14

### Added

* **Cloud deployment on Azure and AWS.** `deploy/azure` (Bicep: Container Apps for the API and the
  scheduler, PostgreSQL Flexible Server, Key Vault, a user-assigned managed identity) and `deploy/aws`
  (CloudFormation: ECS Fargate behind an HTTPS ALB, RDS PostgreSQL with an RDS-managed password,
  Secrets Manager), each with a `deploy.sh` that builds the image and generates the secrets.
  Guides: `docs/DEPLOY_AZURE.md`, `docs/DEPLOY_AWS.md`. `config/lodestar.production.yaml` holds the
  cloud defaults.
* **PostgreSQL storage** (`LODESTAR_DATABASE_URL`, or `LODESTAR_DB_HOST` / `_USER` / `_PASSWORD` / ...)
  for several API replicas. SQLite stays the default for one node.
* **Claude on Azure AI Foundry and Amazon Bedrock** for the optional narrative (`llm.provider:
  foundry | bedrock`, besides `anthropic`). Foundry signs in with the managed identity, Bedrock with the
  task role; no keys needed. Default model Claude Opus 5.5 at low effort. Refusals and outages fall back
  to the templates, and numbers not present in the data are still discarded.
* `serve --forwarded-allow-ips` (env `LODESTAR_TRUSTED_PROXIES`) and a keep-alive longer than cloud
  load balancers' idle timeout. The image installs the cloud extras (`--build-arg EXTRAS=none` for a
  smaller single-host image) and runs as a fixed non-root uid.
* `doctor` checks the model provider, the live-mode session secret, SQLite in cloud deployments and
  chat users without a mapped role. CI runs the suite on PostgreSQL and lints both templates.

### Fixed

* **Attack-path decisions could point at remediation actions that did not exist.**
* **Threat-intel fan-out duplicated findings on every run** and its copies were closed and reopened
  between runs; copies now carry their source and close only when the advisory no longer matches.
* **A connector that returned far fewer findings than usual closed the rest as fixed.** A volume guard
  (`lifecycle.max_drop_pct`, default 50) now holds the findings and raises a coverage gap.
* **Truncated pulls were treated as complete** (paging limits in the REST, Elastic, Sumo Logic and Google
  SecOps adapters), which closed findings that were still open and moved the cursor past unread data.
* **Incremental pulls missed late-arriving events**: cursors now overlap by 5 minutes
  (`overlap_minutes`) and Elastic sorts ascending.
* **File drops read files still being written** (`settle_seconds`, default 60) and silently skipped
  files that did not parse.
* **Advisory e-mail could be spoofed**: sender checks now need aligned DKIM, DMARC or SPF results.
* **KPIs from several sources were added up** even for rates and coverage percentages.
* **Untrusted text in Slack / Teams replies, the dashboard and reports could inject mentions, links or
  markup**; it is now escaped per channel, and the dashboard's embedded data escapes `<`, `>` and `&`.
* Secrets in error messages (URL query strings, tokens, webhook paths) are redacted before they reach
  logs, chat, the audit log or the API.
* The API capped request bodies only after reading them, ran blocking work on the event loop, processed
  Slack retries twice, and treated unmapped chat users as `exec`. Live mode now refuses to start without
  `LODESTAR_SESSION_SECRET`. ITSM submission errors no longer lose the recorded decision.

### Changed

* The default model `claude-sonnet-4-5` is replaced by `claude-opus-5-5` unless `llm.pin_model: true`.
  `llm.max_tokens` is now 16000 (it includes the model's thinking).

## 2.3.0 - 2026-10-04

### Added

* **Licence: Apache License 2.0** (`LICENSE`, `NOTICE`). Until now the repository had no licence, which
  legally meant "all rights reserved": nobody else could use it, in production or otherwise. Apache-2.0
  permits use, modification and commercial or production deployment, with attribution and an explicit
  patent grant. The licence metadata is in `pyproject.toml` (SPDX `Apache-2.0`, licence files in the
  wheel) and on the container image (`org.opencontainers.image.licenses`). `LICENSE` and `NOTICE` are
  copied into the image, and the README has a License section.
* `.github/SECURITY.md`: private vulnerability reporting, response times, supported versions.
* `CONTRIBUTING.md`: contributions under Apache-2.0 with DCO sign-off, and the project's ground rules.
* `lodestar --version`.

## 2.2.3 - 2026-10-03

### Fixed

* **The CI `docker` job had failed on every run since v2.0.0** with exit code 125. The smoke test named its
  container `l`, and Docker requires container names of at least two characters, so `docker run` was
  rejected and the container was never started. The container is now `lodestar-ci`. It binds to
  127.0.0.1:18080, waits up to 60 s for `/healthz`, prints `docker ps` and the container logs when it
  fails, and always shows the last 50 log lines.

## 2.2.2 - 2026-10-03

### Fixed

* **`pip install -r requirements.txt` failed on Windows** with "uvloop does not support Windows". This
  had been the case since v2.0.0. The lock is generated on Linux, so pip-compile pinned uvloop (a Linux and
  macOS speed-up pulled in by `uvicorn[standard]`) without its platform marker. The pin now carries
  `sys_platform != "win32"`, and uvicorn uses asyncio on Windows. `make lock` now runs
  `scripts/lock.py`, which re-applies the marker on every regeneration. A regression test checks the lock,
  and a new **windows** CI job installs the lock and runs validate and the demo on `windows-latest`.

## 2.2.1 - 2026-10-03

### Fixed

* **Demo page (GitHub Pages) returned 404 while every deploy run was green.** The workflow now checks
  in its build job that Pages publishes from GitHub Actions, and fails with a clear error if Pages is off
  or set to "Deploy from a branch". A new **verify** job downloads the published URL after each deploy and
  fails unless it serves the dashboard. Re-run *demo-dashboard* after setting Settings → Pages → Source:
  GitHub Actions. Troubleshooting is in `docs/GITHUB_SETUP.md`.
* GitHub Actions moved to their Node 24 releases (checkout v7.0.1, setup-python v7.0.0, upload-artifact
  v7.0.1, configure-pages v6.0.0, upload-pages-artifact v5.0.0, deploy-pages v5.0.1), pinned by SHA. This
  removes the Node 20 deprecation warnings.
* The Pages workflow also runs when `requirements.txt` changes, and no longer cancels a deployment in
  progress.

## 2.2.0 - 2026-10-03

### Added

* **Ingestion cadence per domain.** `lodestar schedule` now wakes every 15 minutes (`--tick-minutes`), and
  each source is fetched on its own cadence. The defaults are 15 min for SOC, EDR and fraud; 30 min for
  identity, e-mail and WAF; hourly for network and intel; 4 h for cloud and PAM; 6 h for VMDR and brand;
  12 h for backup; and daily for SAST and DAST. `interval_minutes` overrides the cadence per connector or
  source.
* **Ingestion sanity test: `lodestar check-ingestion [--domain] [--json] [--full]`.** It fetches every source
  now and grades it PASS, WARN or FAIL. The checks are reachability and auth, volume bounds, schema drift,
  field mapping, CMDB match, freshness, timestamps and telemetry. Nothing is stored, and the exit code is 1
  on FAIL. Each source can carry an `expect:` block with its thresholds.
* **Continuous ingestion validation: IngestionMonitorAgent (phase 0).** It runs in every run and gives each
  source a state: healthy, retrying, failing, stale, volume_drop, volume_spike, degraded or awaiting_data.
  Failing, stale and volume-drop sources raise a COVERAGE_GAP finding that resolves itself on recovery,
  and add a health issue to the control.
* **Ingestion alerts.** Slack, Teams or a generic JSON webhook, sent on entering a state, every 24 h while it
  lasts, and on recovery (`ingestion.alerts`).
* **Ingestion visibility.** An "Ingestion health" table on the dashboard, `GET /api/ingestion`, ingestion
  state in `lodestar run`, `doctor` and the scheduler log, and Prometheus `lodestar_source_state`,
  `lodestar_source_consecutive_failures` and `lodestar_source_cadence_minutes`.
* **Schema-drift detection.** A `field_map` column missing from every row is reported (the vendor renamed
  a field).
* **LODESTAR MCP server.** A read-only Model Context Protocol endpoint at `/mcp/` on the API, plus
  `lodestar mcp` over stdio. It has twelve tools: overview, priorities, findings, attack paths, KRIs,
  decisions, controls, ingestion health and the live ingestion check. It uses the same API keys, OIDC
  bearer tokens, roles and organisation scoping as the REST API. TLP:RED items are redacted and tool calls
  are audit-logged. See `docs/MCP.md`.
* **`mcp` adapter.** It ingests from a vendor's MCP server by calling one named tool, and refuses tools
  annotated as not read-only.
* `docs/INGESTION_OPERATIONS.md` and `docs/MCP.md`.

### Changed

* A source that is skipped by its cadence or fails once contributes its last good health, aged by the
  time since collection, instead of coverage 0 and data age 999 h. A single timeout no longer raises a
  HIGH "control stale" finding, and a skipped mandatory domain no longer counts as "not integrated".
* Store schema v3: `connector_state` keeps consecutive failures, last good health and monitor state. A new
  `source_runs` table holds the fetch history and is pruned after 30 days. The migration is automatic.
* Connector state is stamped with the run's clock, so cadences line up with scheduler ticks.
* `--interval-hours` on `schedule` is still accepted, and sets the tick.
* New dependency: `mcp` (Model Context Protocol SDK).

### Fixed

* LODESTAR-generated findings raised after the lifecycle agent ran (control health `ctl-*`) were marked
  resolved by the same save that re-raised them, so they flipped between open and resolved on every
  other run.
* The `data/drop/<domain>` folders were never committed (the `.gitignore` negation could not re-include
  them), so a fresh clone reported "drop folder not found". They are now in the repository.

## 2.1.0 - 2026-10-03

### Added

* **Six SIEM platforms, SIEM-first.** New native adapters for **IBM QRadar** (AQL / Ariel search and the
  open-offense list), **Elastic Security, OpenSearch and the Wazuh indexer** (ES|QL or Query DSL),
  **Sumo Logic** (Search Job API) and **Google Security Operations** (Chronicle UDM search, preview), next to
  Microsoft Sentinel and Splunk.
* **`http_json` adapter** for any SIEM or tool with a REST/JSON read API (LogRhythm, Exabeam, Securonix,
  FortiSIEM, InsightIDR, ArcSight, Falcon Next-Gen SIEM ...): bearer, header, basic or OAuth2 authentication,
  `{since}` placeholders, link / next-field pagination.
* **Threat-intel hunting in QRadar and Elastic / OpenSearch**, as well as Sentinel and Splunk.
* `lodestar init --siem qradar | elastic | sumologic | google_secops` with ready-made templates for EDR,
  SOC and firewall (and a Splunk firewall template).
* **`docs/SIEM_INTEGRATION.md`**: supported platforms and support level, least privilege, setup per SIEM,
  mapping and sync modes, hunting, limits and troubleshooting. README "Supported SIEM platforms" table.
* Dependabot, CODEOWNERS and this changelog.

### Changed

* GitHub Actions pinned to commit SHAs, with `persist-credentials: false` and job timeouts; CI also runs on tags.
* Connector catalogue lists `http_json` and the SIEM adapters for every connector agent.
* `docs/GITHUB_SETUP.md` covers repositories whose `main` branch requires pull requests.

### Fixed

* The README claimed QRadar support that did not exist; it is now real and tested (PEER_REVIEW PR-41).

## 2.0.0 - 2026-10-01

Production-ready for other teams in any industry, live in one to two days: `init` and `doctor`, finding
lifecycle with history, asset and identity resolution, SIEM-first connectors (Sentinel, Splunk) and IOC
hunting, KRI provenance, OIDC single sign-on, org-scoped access, metrics, readiness checks and backups.
Earlier versions: see the tags and `docs/PEER_REVIEW.md`.
