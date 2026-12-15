# Deploying LODESTAR on AWS (ECS Fargate + Amazon Bedrock)

One script builds the image, stores the secrets and deploys a CloudFormation stack into an
existing VPC. Plan half a day for the first run, most of it spent on the connector settings and
SSO for your organisation.

![LODESTAR on AWS, high-level design](architecture/hld-aws.png)

The low-level design (subnets, security groups, roles) is in
[architecture/ARCHITECTURE_ANY_CLOUD.md](architecture/ARCHITECTURE_ANY_CLOUD.md#low-level-design-aws).

| Resource | Purpose |
|---|---|
| AWS WAF web ACL on the ALB | Sign-in rate limit (100 posts to `/login` per 5 minutes per address), 3000 requests per 5 minutes per address, IP reputation, common, known-bad-input and SQL injection rule groups |
| ALB, HTTPS only (HTTP redirects) | TLS 1.2/1.3, invalid headers dropped, health check `/healthz` |
| ECS service `lodestar-api` | Dashboard, API, chat, webhooks, MCP. Rolls back a failed deployment. Read-only root filesystem. |
| ECS service `lodestar-scheduler` | Pipeline every 15 minutes, reports, chat brief, ingestion alerts |
| RDS PostgreSQL 16 | Encrypted, private, 14-day backups, deletion protection, snapshot on delete |
| Secrets Manager | `lodestar/app` (API keys, webhook / session / metrics secrets) and the RDS-managed master password |
| S3 bucket | `drops/` for file exports, `reports/` for published reports. SSE-KMS, versioned, public access blocked, TLS only, owner-enforced. |
| Task role | Read `drops/*`, read and write `reports/*`, and `bedrock-mantle:CreateInference` in this region |
| CloudWatch Logs `/ecs/lodestar` | JSON log lines for 90 days |

## Before you start

* AWS CLI v2 logged in with rights to create the resources above and IAM roles, and Docker.
* A VPC with two public subnets (load balancer) and two private subnets with outbound internet
  through a NAT gateway (tasks and database). The tasks need outbound HTTPS for ECR, Secrets
  Manager, Bedrock and your SIEM / vendor APIs. VPC endpoints work instead of NAT for AWS services.
* An ACM certificate for the hostname users will open, e.g. `lodestar.example.com`.
* For Claude: in the Bedrock console, open **Model access** in your region and make sure Claude
  Opus 5.5 is available to the account. Without it, set `LLM_PROVIDER=none`: the brief then uses
  its built-in templates, and every number is the same.
* Edit `config/lodestar.production.yaml` for your organisation: `org`, `assets`, the `connectors`
  you use, `security.oidc.role_map`, and `chatops` if you use Slack or Teams.

## Deploy

```bash
AWS_REGION=me-central-1 VPC=vpc-0123 \
PUBLIC_SUBNETS=subnet-a,subnet-b PRIVATE_SUBNETS=subnet-c,subnet-d \
CERT_ARN=arn:aws:acm:me-central-1:123456789012:certificate/... \
PUBLIC_URL=https://lodestar.example.com \
./deploy/aws/deploy.sh
```

Optional: `ALLOWED_CIDR` (who can reach the load balancer, default everyone), `NAME`, `TAG`,
`LLM_PROVIDER=anthropic` with `ANTHROPIC_API_KEY`, `ROTATE=1` to generate new app secrets,
`ENABLE_WAF=false` (only when another WAF fronts the load balancer), `ECS_EXEC=true` (see below).

Re-running the script is safe: it keeps the secrets already in Secrets Manager. Images are
immutable, so bump `TAG` for a new build.

## After the first deployment

1. **DNS.** Point `PUBLIC_URL`'s hostname (CNAME or Route 53 alias) at the `LoadBalancerDns` output.
2. **SSO.** Add the `OidcRedirectUri` output to your identity provider's app, then add
   `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` as below.
3. **API keys** for scripts:
   `aws secretsmanager get-secret-value --secret-id lodestar/app --query SecretString --output text`.
4. **Check it.** ECS Exec is off by default, because it needs a writable root filesystem. For a support
   session deploy once with `ECS_EXEC=true` (needs the Session Manager plugin for the AWS CLI), run
   `aws ecs execute-command --cluster <cluster> --task <task> --container api --interactive --command "python -m lodestar doctor"`,
   then deploy again without it. The `llm` line confirms Bedrock access, `store` the database.

## Connector and SSO settings

Add them to the two task definitions in `deploy/aws/lodestar.yaml`: plain values under
`Environment`, secrets under `Secrets` from Secrets Manager. The simplest way is to add keys to
the `lodestar/app` secret and reference them like the existing ones:

```yaml
            - {Name: AZ_CLIENT_SECRET, ValueFrom: !Sub "${AppSecretArn}:az_client_secret::"}
            - {Name: OIDC_CLIENT_SECRET, ValueFrom: !Sub "${AppSecretArn}:oidc_client_secret::"}
```

```bash
aws secretsmanager get-secret-value --secret-id lodestar/app --query SecretString --output text \
  | jq '. + {az_client_secret: "<secret>", oidc_client_secret: "<secret>"}' \
  | aws secretsmanager put-secret-value --secret-id lodestar/app --secret-string file:///dev/stdin
```

Then run the script again. ECS reads secrets when a task starts, so a change takes effect on the
next deployment.

## Claude on Amazon Bedrock

* The tasks call `https://bedrock-mantle.<region>.api.aws/anthropic/v1/messages`, signed with the
  task role's temporary credentials. There is no API key.
* Model id: `anthropic.claude-opus-5-5` (stack parameter `BedrockModel`).
* The task role allows `bedrock-mantle:CreateInference` in the stack's region only. Narrow `Resource` to
  the model ARNs once you have them from CloudTrail.
* Bedrock has no server-side fallback. Set `llm.fallback_model` to retry a refused request once on
  another model. A refusal or an outage otherwise falls back to the templates.
* The model writes only the narrative around scored data. Numbers it writes that are not in the
  data are discarded.

## Hardening options

* Narrow `ALLOWED_CIDR` to your corporate egress / VPN. WAF is on by default; its blocked requests are in
  the WAF console's sampled requests and CloudWatch metrics.
* **Database logins.** The API and scheduler connect as `lodestar_app`, which can only read and write the
  LODESTAR tables. A `db-migrate` container in each task runs first with the RDS master user (the only
  container that gets that secret), applies the schema and keeps `lodestar_app` in step with the `db_password`
  key of `lodestar/app`, which `deploy.sh` generates. Details: [PRODUCTION.md](PRODUCTION.md#database-logins-postgresql).
* `DbMultiAz=true` for a standby database in a second zone.
* `ApiDesiredCount` up to 5. Sessions are signed cookies, so any task serves any user. Slack
  event retries are de-duplicated per task.
* Deny long-term Bedrock API keys in the account (see the Bedrock documentation): the stack never
  uses them.

## File drops and published reports

`file_drop` connectors read the newest export under `s3://<DataBucket>/drops/<domain>/`
(`LODESTAR_DROP_URL`). Give each export job its own IAM identity with `s3:PutObject` on `drops/*` only:

```bash
aws s3 cp accounts.json s3://<DataBucket>/drops/pam/accounts-$(date +%F).json
```

Exports expire after `DropRetentionDays` (90). Reports are written to `/tmp/reports` (the root
filesystem is read-only) and published to `s3://<DataBucket>/reports/<org>/`. They are also kept in the
database and served by the API.
