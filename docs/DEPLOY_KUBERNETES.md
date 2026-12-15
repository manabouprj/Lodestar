# Deploying LODESTAR on Kubernetes (AKS, EKS, GKE, OpenShift, on premises)

The Helm chart in `deploy/kubernetes/helm/lodestar` runs the API and the scheduler on any conformant cluster
(Kubernetes 1.27 or later). It holds nothing cloud-specific: the database is reached over the PostgreSQL
protocol, files over S3, Blob or GCS, and cloud identity is attached to the ServiceAccount. Values for each
cluster type are in `deploy/kubernetes/examples`.

`<name>` is the release name, or `<release>-lodestar` when the release name does not contain "lodestar". The layout is in [architecture/ARCHITECTURE_ANY_CLOUD.md](architecture/ARCHITECTURE_ANY_CLOUD.md#kubernetes-aks-eks-gke-on-premises).

| Object | Purpose |
|---|---|
| Deployment `<name>-api` | Dashboard, API, chat, webhooks, MCP. 2 replicas or more, autoscaled on CPU, spread across zones, disruption budget. Probes on `/healthz` and `/readyz`. |
| Deployment `<name>-scheduler` | Pipeline every `scheduler.tickMinutes`. One replica, replaced with `Recreate`; runs are also serialised by a lease in PostgreSQL. |
| ConfigMap | The LODESTAR YAML when you pass `config.inline`; otherwise the file in the image is used |
| Secret or CSI volume | Secrets mounted as files under `/run/secrets/lodestar` |
| ServiceAccount | Carries the workload identity annotation; no token mounted unless you ask for one |
| NetworkPolicy | API: ingress only on its port. Scheduler: no ingress. |
| Ingress (optional) | Your controller and its WAF |

Every pod runs as uid 10001 with a read-only root filesystem, all capabilities dropped, `RuntimeDefault`
seccomp, no privilege escalation and a memory-backed `/tmp`, so the chart installs in a namespace that
enforces the **restricted** Pod Security Standard.

## Before you start

* A PostgreSQL 14 or later database the cluster can reach (Azure Database for PostgreSQL, RDS, Cloud SQL,
  CloudNativePG, or your own), and its administrator login in a Secret (key `LODESTAR_DB_ADMIN_PASSWORD`,
  `database.migrate.existingSecret`, with `database.migrate.adminUser`). A pre-install and pre-upgrade Job runs
  `lodestar db-migrate` with it; the API and scheduler connect as `lodestar_app`, which can only read and
  write the LODESTAR tables. Details: [PRODUCTION.md](PRODUCTION.md#database-logins-postgresql).
* Object storage for file drops and reports (S3, Blob Storage, GCS, or an S3-compatible store such as MinIO or
  Ceph), or leave `objectStorage` empty if you use no `file_drop` connectors.
* The image in a registry the cluster can pull from. Build and push it yourself, and pin the digest:

  ```bash
  docker build -t registry.example.com/lodestar:2.5.0 . && docker push registry.example.com/lodestar:2.5.0
  docker buildx imagetools inspect registry.example.com/lodestar:2.5.0 --format '{{json .Manifest.Digest}}'
  ```

* Your LODESTAR configuration: either `config/lodestar.production.yaml` baked into the image, or the whole file
  in `config.inline`. Secrets stay `${ENV_VAR}` references in either case.

## Secrets

Use one of these, never secret values in a values file:

| Option | Values | When |
|---|---|---|
| Existing Secret | `secrets.existingSecret: lodestar` | External Secrets Operator, Sealed Secrets, Vault Secrets Operator, or `kubectl create secret` |
| Secrets Store CSI driver | `secrets.csi.enabled: true`, `secrets.csi.secretProviderClass: <name>` | Key Vault, Secrets Manager, Secret Manager or Vault, read at pod start with the workload identity |
| Chart-created Secret | `secrets.create: {...}` | Tests only: the values end up in Helm release data |

The chart refuses to render with none of them. The keys (file names) are the setting names:
`LODESTAR_API_KEYS`, `LODESTAR_SESSION_SECRET`, `LODESTAR_WEBHOOK_SECRET`, `LODESTAR_METRICS_TOKEN`,
`LODESTAR_DB_PASSWORD` (or a whole `LODESTAR_DATABASE_URL`), and any connector or SSO secrets your
configuration references, such as `OIDC_CLIENT_SECRET`. For example:

```bash
gen() { python3 -c "import secrets;print(secrets.token_urlsafe($1))"; }
kubectl create namespace lodestar
kubectl label namespace lodestar pod-security.kubernetes.io/enforce=restricted
kubectl -n lodestar create secret generic lodestar \
  --from-literal=LODESTAR_API_KEYS="ciso:$(gen 32),analyst:$(gen 32),exec:$(gen 32)" \
  --from-literal=LODESTAR_SESSION_SECRET="$(gen 48)" \
  --from-literal=LODESTAR_WEBHOOK_SECRET="$(gen 40)" \
  --from-literal=LODESTAR_METRICS_TOKEN="$(gen 32)" \
  --from-literal=LODESTAR_DB_PASSWORD='<database password>'
```

With the CSI driver, name the objects in the SecretProviderClass after the same setting names (the
`objectAlias` / `fileName` field), so each becomes a file of that name.

## Install

```bash
cp deploy/kubernetes/examples/values-aks.yaml my-values.yaml     # or -eks, -gke, -onprem; fill in the <...>
helm upgrade --install lodestar deploy/kubernetes/helm/lodestar -n lodestar -f my-values.yaml
helm test lodestar -n lodestar
```

| Cluster | Identity | Database | Files | Edge |
|---|---|---|---|---|
| AKS (`values-aks.yaml`) | Entra Workload ID: user-assigned identity with Storage Blob Data Contributor on the container and Cognitive Services User on Foundry | Flexible Server, private access | `az://` | Application Gateway for Containers with a WAF policy |
| EKS (`values-eks.yaml`) | IRSA or EKS Pod Identity: role with the S3 prefixes and `bedrock-mantle:CreateInference` | RDS | `s3://` | AWS Load Balancer Controller ALB with a WAF web ACL |
| GKE (`values-gke.yaml`) | Workload Identity Federation: Google service account with object access on the bucket and Vertex AI User | Cloud SQL, private IP | `gs://` | GKE Ingress with a Cloud Armor policy (BackendConfig) |
| Any (`values-onprem.yaml`) | Static keys from the Secret (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) | CloudNativePG or existing | `s3://` with `objectStorage.s3EndpointUrl` | ingress-nginx with `limit-rpm` |

Whatever the edge, add a rate limit on `POST /login`. The application also locks out an address after
`auth.maxFailures` failed sign-ins in `auth.windowSeconds` (10 in 5 minutes by default), but that counter is
per replica.

## After the install

1. **Check it**: `kubectl -n lodestar exec deploy/lodestar-api -- python -m lodestar doctor`.
2. **First run** without waiting for the scheduler:
   `kubectl -n lodestar exec deploy/lodestar-scheduler -- python -m lodestar run`.
3. **SSO.** Add `https://<host>/auth/callback` to your identity provider's app, the OIDC issuer and client id
   under `env`, and `OIDC_CLIENT_SECRET` to your secret source, then `helm upgrade`.
4. **Write file drops** with each export job's own identity, under `drops/<domain>/` in the bucket or
   container.

## Upgrades

`helm upgrade` with a new `image.digest`. The API rolls one pod at a time; the scheduler is stopped before
the new one starts, so two pipelines never overlap. Database migrations run when the new version starts.

## Tested

The chart was rendered with `helm lint` and `helm template`, accepted by a Kubernetes 1.31 API server
(server-side dry run) in a namespace that enforces the restricted Pod Security Standard, and its pod spec was
run in a container with the same user, read-only root filesystem, dropped capabilities and mounted secret
layout against PostgreSQL and S3-compatible storage. It has not yet been installed on AKS, EKS or GKE.
