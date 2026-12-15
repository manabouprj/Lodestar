# LODESTAR on any cloud

LODESTAR is one container image and one PostgreSQL database. Everything that differs between clouds sits
behind four small seams, so the same image runs on Azure, AWS, Google Cloud, any Kubernetes cluster, or a
single host with Docker Compose.

| Seam | Setting | Azure | AWS | Google Cloud | Kubernetes / Compose |
|---|---|---|---|---|---|
| Database | `LODESTAR_DATABASE_URL` or `LODESTAR_DB_HOST` / `_PORT` / `_NAME` / `_USER` / `_PASSWORD` / `_SSLMODE` | PostgreSQL Flexible Server, private VNet | RDS PostgreSQL, private subnets | Cloud SQL, private IP | any PostgreSQL 14+; SQLite for one node |
| Object storage (file drops and published reports) | `LODESTAR_DROP_URL`, `LODESTAR_REPORTS_URL` | `az://<account>/<container>/<prefix>` (Entra token) | `s3://<bucket>/<prefix>` (task role) | `gs://<bucket>/<prefix>` (service account) | `file://`, or any S3-compatible store with `LODESTAR_S3_ENDPOINT_URL` |
| Secrets | files: `NAME_FILE=/path` or a directory `LODESTAR_SECRETS_DIR`; plain env still works | Key Vault, mounted as a Container Apps secret volume | Secrets Manager, injected by ECS | Secret Manager, mounted as files | Kubernetes Secret or Secrets Store CSI volume; Compose secrets |
| Language model (optional narrative) | `llm.provider: none \| anthropic \| foundry \| bedrock \| vertex` | AI Foundry, managed identity | Bedrock, task role | Vertex AI, service account | Anthropic API key, or none |

Code: [`lodestar/objstore.py`](../../lodestar/objstore.py) (storage), [`lodestar/config.py`](../../lodestar/config.py)
(`load_secret_files`, database URL), [`lodestar/llm.py`](../../lodestar/llm.py) (providers).

The application holds no cloud SDK calls outside these modules. Identity comes from the platform
(managed identity, task role, workload identity), so no cloud keys are stored anywhere.

## Contents

1. [High-level design: Azure](#high-level-design-azure)
2. [High-level design: AWS](#high-level-design-aws)
3. [Low-level design: AWS](#low-level-design-aws)
4. [Low-level design: Azure](#low-level-design-azure)
5. [Google Cloud](#google-cloud)
6. [Kubernetes (AKS, EKS, GKE, on premises)](#kubernetes-aks-eks-gke-on-premises)
7. [Inside the container](#inside-the-container)
8. [Key flows](#key-flows)
9. [Security controls by layer](#security-controls-by-layer)
10. [Redrawing the diagrams](#redrawing-the-diagrams)

## High-level design: Azure

Template: [`deploy/azure/main.bicep`](../../deploy/azure/main.bicep). Guide: [DEPLOY_AZURE.md](../DEPLOY_AZURE.md).

![LODESTAR on Azure, high-level design](hld-azure.png)

## High-level design: AWS

Template: [`deploy/aws/lodestar.yaml`](../../deploy/aws/lodestar.yaml). Guide: [DEPLOY_AWS.md](../DEPLOY_AWS.md).

![LODESTAR on AWS, high-level design](hld-aws.png)

## Low-level design: AWS

![LODESTAR on AWS, low-level design](lld-aws.png)

| Path | Port / protocol | Allowed by |
|---|---|---|
| Internet to ALB | 443 TLS 1.2+ (80 redirects) | WAF web ACL, ALB security group (`AllowedCidr`) |
| ALB to API tasks | 8080 HTTP inside the VPC | task security group: ALB group only |
| Tasks to RDS | 5432 TLS (`sslmode=require`) | database security group: task group only |
| Tasks to S3, Bedrock, Secrets Manager, source APIs | 443 via NAT | task role (S3 prefixes, Bedrock in this region), execution role (2 secret ARNs) |
| Exporters to S3 | 443 | their own IAM identity with `s3:PutObject` on `drops/*` only |

## Low-level design: Azure

![LODESTAR on Azure, low-level design](lld-azure.png)

| Path | Port / protocol | Allowed by |
|---|---|---|
| Internet to `lodestar-api` | 443 (Container Apps ingress, HTTP redirected) | `allowedIngressCidrs` IP restrictions |
| Apps to PostgreSQL | 5432 TLS 1.2+ | delegated subnet, private DNS zone, no public endpoint |
| Apps to Blob storage | 443 | VNet service endpoint + storage firewall, Entra token, `Storage Blob Data Contributor` on the container only |
| Apps to Key Vault | at revision start | managed identity with `Key Vault Secrets User` |
| Apps to AI Foundry | 443 | managed identity with `Cognitive Services User` |

Existing 2.4 deployments with a public PostgreSQL server keep working: `deploy.sh` detects the public
server and keeps `privateNetwork=false` until you migrate (see DEPLOY_AZURE.md).

## Google Cloud

Terraform: [`deploy/gcp`](../../deploy/gcp). Guide: [DEPLOY_GCP.md](../DEPLOY_GCP.md).

```mermaid
flowchart LR
  users([CISO, analysts]) -->|HTTPS| lb
  hooks([Webhook senders, Slack / Teams]) -->|signed POST| lb
  subgraph gcp [Google Cloud project]
    lb["External HTTPS load balancer<br/>managed certificate, TLS 1.2+ MODERN"]
    armor["Cloud Armor<br/>allowlist, SQLi/XSS, /login 20 per min, 600 per min per IP"]
    lb --- armor
    subgraph run [Cloud Run]
      api["Service lodestar-api<br/>min..max instances, read-only secrets as files"]
      job["Job lodestar-pipeline<br/>lodestar schedule --once"]
    end
    sched["Cloud Scheduler<br/>every 15 min, OAuth"] -->|jobs:run| job
    lb -->|serverless NEG| api
    subgraph vpc [VPC, direct egress]
      sql[("Cloud SQL PostgreSQL 16<br/>private IP, TLS only, PITR")]
    end
    api -->|5432 TLS| sql
    job -->|5432 TLS| sql
    gcs[("GCS bucket<br/>drops/, reports/<br/>uniform access, no public access")]
    sm["Secret Manager<br/>api keys, session, webhook, metrics, db password"]
    vertex["Vertex AI<br/>Claude (optional)"]
    api --> gcs
    job --> gcs
    sm -. mounted at start .-> api
    sm -. mounted at start .-> job
    job -. narrative .-> vertex
  end
  exporters([CSV / JSON exporters]) -->|objects.create on drops/| gcs
  job -->|read-only API pulls| tools([SIEM, XDR, VM ...])
```

Without a `domain`, the service keeps its `run.app` address and Cloud Armor is not in the path; set
`domain` for production. The app does its own authentication, so the service allows unauthenticated
invocation while ingress is limited to the load balancer when `domain` is set.

## Kubernetes (AKS, EKS, GKE, on premises)

Helm chart: [`deploy/kubernetes/helm/lodestar`](../../deploy/kubernetes/helm/lodestar), with values for
each cluster type in [`deploy/kubernetes/examples`](../../deploy/kubernetes/examples). Guide:
[DEPLOY_KUBERNETES.md](../DEPLOY_KUBERNETES.md).

```mermaid
flowchart LR
  client([Users, webhook senders]) -->|HTTPS| ing
  subgraph cluster [Kubernetes cluster]
    ing["Ingress<br/>(App Gateway for Containers, ALB + WAF,<br/>GKE ingress + Cloud Armor, ingress-nginx)"]
    subgraph ns ["Namespace lodestar (Pod Security: restricted)"]
      svc["Service lodestar-api"]
      api["Deployment lodestar-api<br/>2+ replicas, HPA, PDB,<br/>zone spread"]
      sch["Deployment lodestar-scheduler<br/>1 replica, Recreate"]
      cm["ConfigMap<br/>lodestar.yaml"]
      sec["Secret or CSI volume<br/>/run/secrets/lodestar"]
      np["NetworkPolicy<br/>API: ingress on 8080 only<br/>scheduler: no ingress"]
    end
    ing --> svc --> api
    cm -.-> api
    cm -.-> sch
    sec -.-> api
    sec -.-> sch
  end
  api --> db[("PostgreSQL<br/>managed or in cluster")]
  sch --> db
  api --> obj[("Object storage<br/>S3, Blob, GCS, MinIO")]
  sch --> obj
  sch --> tools([Security tools, read only])
  sa["ServiceAccount<br/>workload identity annotation,<br/>no token automount"] -.-> api
  sa -.-> sch
```

Every pod runs as uid 10001 with a read-only root filesystem, all capabilities dropped,
`RuntimeDefault` seccomp, and a memory-backed `/tmp`. The chart refuses to render without a secret
source (`secrets.existingSecret`, `secrets.csi` or, for tests only, `secrets.create`).

## Inside the container

One image runs every role: `lodestar serve` (API), `lodestar schedule` (scheduler loop) or
`lodestar schedule --once` (a scheduled job, as on Cloud Run).

```mermaid
flowchart TB
  subgraph image [lodestar image]
    direction TB
    subgraph api [API process: uvicorn + FastAPI]
      routes["Routes<br/>/ dashboard, /api/*, /api/ingest/{domain},<br/>/mcp/, /metrics, /healthz, /readyz"]
      auth["Auth<br/>API keys + roles, OIDC, sessions + CSRF,<br/>HMAC webhooks, sign-in throttle"]
      routes --> auth
    end
    subgraph pipe [Pipeline: orchestrator with per-organisation lease]
      direction LR
      conn["21 connector agents<br/>adapters: SIEM, Graph, Tenable,<br/>file_drop, webhook ..."] --> core["Core agents<br/>data quality, ingestion monitor,<br/>lifecycle, intel, correlation,<br/>prioritisation, decision"]
      core --> rep["Reporting + narrative<br/>(LLM output passes a numeric grounding check)"]
    end
    store["Store<br/>SQLite or PostgreSQL, migrations, leases"]
    objs["objstore<br/>file:// s3:// az:// gs://"]
    cfg["Config<br/>YAML with ${ENV}, secrets from files"]
    auth --> store
    core --> store
    conn --> objs
    rep --> objs
    cfg -.-> api
    cfg -.-> pipe
  end
```

## Key flows

### Sign-in and API keys with brute-force protection

```mermaid
sequenceDiagram
  autonumber
  participant U as Browser or script
  participant E as Edge (WAF / Cloud Armor / ingress)
  participant A as API replica
  participant T as AuthThrottle (per replica)
  U->>E: POST /login (API key) or request with X-API-Key
  E->>E: rate rule for /login and per-IP limit
  alt over the edge limit
    E-->>U: 403 or 429
  else allowed
    E->>A: forward (X-Forwarded-For from a trusted proxy only)
    A->>T: blocked(client address)?
    alt 10 failures in 5 minutes
      T-->>A: yes
      A-->>U: 429 + Retry-After (even with a valid key)
    else
      A->>A: constant-time key compare, role lookup
      alt key wrong
        A->>T: record failure
        A-->>U: 401
      else key right
        A-->>U: signed session cookie (HttpOnly, SameSite, Secure) + CSRF cookie,<br/>or the API response
      end
    end
  end
```

### Signed webhook ingestion

```mermaid
sequenceDiagram
  autonumber
  participant S as SOAR, scanner or fraud engine
  participant A as API
  participant D as Database
  S->>A: POST /api/ingest/{domain}?org=key<br/>X-Lodestar-Timestamp: unix seconds (optional or required)<br/>X-Lodestar-Signature: sha256=HMAC(timestamp.body)
  A->>A: body size limit (413), timestamp within 5 minutes
  A->>A: HMAC with LODESTAR_WEBHOOK_SECRET_<ORG>, constant-time compare
  alt timestamp stale or signature wrong
    A-->>S: 401
  else valid
    A->>D: upsert items (each needs finding_id), source health, audit entry
    A-->>S: 202 accepted: n
    Note over A,D: the next pipeline run reads the stored items<br/>through the webhook adapter
  end
```

### File drop pulled from object storage

```mermaid
sequenceDiagram
  autonumber
  participant X as Exporter (PAM, proxy, DLP ...)
  participant O as Object storage drops/<domain>/
  participant P as Scheduler pipeline
  participant D as Database
  X->>O: put export.json or export.csv (own identity, write-only to drops/)
  P->>O: list drops/<domain>/ (workload identity)
  O-->>P: objects with modification time
  P->>P: skip objects newer than settle_seconds (still being written),<br/>pick the newest
  P->>O: get object
  P->>P: parse, normalise to Finding / ControlHealth
  P->>D: store findings and source health
  Note over P: no object, or older than max_age_hours: source marked stale,<br/>earlier findings are kept, never resolved
```

### Report publishing

```mermaid
sequenceDiagram
  autonumber
  participant P as Scheduler or `lodestar report`
  participant D as Database
  participant L as LLM provider (optional)
  participant O as Object storage reports/<org>/
  P->>D: read latest results and history
  P->>P: render HTML, Markdown, JSON, CSV (templates)
  opt llm.provider is set
    P->>L: narrative request with the numbers
    L-->>P: draft text
    P->>P: drop any sentence with a number not in the data
  end
  P->>P: write to /tmp/reports (read-only root filesystem)
  P->>O: upload each file (reports_publish_url)
```

## Security controls by layer

| Layer | Control | Where |
|---|---|---|
| Edge | WAF or Cloud Armor: managed rules, SQLi, `/login` rate rule, per-IP rate limit, source allowlists | AWS template, GCP Terraform, Helm examples, Compose nginx |
| Transport | TLS 1.2+ at the edge and to the database; HSTS from the app | all templates |
| Application | API keys with roles, OIDC, sessions with CSRF, HMAC on webhooks and chat, sign-in throttle, request size limits, security headers | `lodestar/api` |
| Identity | Managed identity, task role, workload identity; no cloud keys | all templates |
| Secrets | Files, not environment variables, where the platform allows it (Azure, GCP, Kubernetes, Compose); ECS injects into the environment | `load_secret_files` |
| Data | Database and buckets private, encrypted, versioned; storage access scoped to `drops/` and `reports/`; the app connects as a login with table rights only; schema changes run as the administrator in a separate migration job | templates, [`lodestar db-migrate`](../PRODUCTION.md#database-logins-postgresql) |
| Runtime | Non-root uid 10001, read-only root filesystem, no capabilities, seccomp, `/tmp` only | Dockerfile, Helm chart, AWS and Azure templates |
| Supply chain | Actions pinned to commit SHAs, immutable ECR tags with scan on push, image digest pinning in Helm and GCP | CI, templates |

The review findings that led to these controls are in [SECURITY_REVIEW_2.5.md](../SECURITY_REVIEW_2.5.md).

## Redrawing the diagrams

The four pictures are drawn from code with the [diagrams](https://diagrams.mingrammer.com/) library, which
uses the official Azure and AWS icon sets:

```bash
sudo apt-get install graphviz       # or: brew install graphviz
pip install "diagrams==0.25.1"
cd docs/architecture && python draw.py
```

The Mermaid diagrams render on GitHub as they are.
