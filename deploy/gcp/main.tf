# LODESTAR on Google Cloud: Cloud Run (API) + Cloud Run job on Cloud Scheduler (pipeline) + Cloud SQL for
# PostgreSQL on a private IP + Cloud Storage (file drops and reports) + Secret Manager + Vertex AI (Claude)
# + optional HTTPS load balancer with Cloud Armor. Nothing listens on a public IP except the load balancer.

locals {
  labels = { app = var.name, managed-by = "terraform" }
  # Secrets are mounted as files and read through NAME_FILE (never plain environment variables).
  app_secrets = toset(concat(
    ["LODESTAR_API_KEYS", "LODESTAR_SESSION_SECRET", "LODESTAR_WEBHOOK_SECRET", "LODESTAR_METRICS_TOKEN", "LODESTAR_DB_PASSWORD"],
    var.llm_provider == "anthropic" ? ["ANTHROPIC_API_KEY"] : [],
    var.extra_secrets,
  ))
  secret_id = { for s in local.app_secrets : s => lower(replace("${var.name}-${s}", "_", "-")) }
  env = merge(var.extra_env, {
    LODESTAR_CONFIG             = "/app/config/lodestar.production.yaml"
    LODESTAR_NO_DOTENV          = "1"
    LODESTAR_LOG_FORMAT         = "json"
    LODESTAR_REPORTS_DIR        = "/tmp/reports"
    LODESTAR_DB_HOST            = google_sql_database_instance.db.private_ip_address
    LODESTAR_DB_NAME            = google_sql_database.app.name
    LODESTAR_DB_USER            = "lodestar_app" # rows only; created by the db-migrate job, not through the Cloud SQL API
    LODESTAR_DB_SSLMODE         = "require"
    LODESTAR_DROP_URL           = "gs://${google_storage_bucket.data.name}/drops"
    LODESTAR_REPORTS_URL        = "gs://${google_storage_bucket.data.name}/reports"
    LODESTAR_LLM_PROVIDER       = var.llm_provider
    ANTHROPIC_VERTEX_PROJECT_ID = var.project_id
    CLOUD_ML_REGION             = var.vertex_region
    LODESTAR_PUBLIC_URL         = var.domain == "" ? "" : "https://${var.domain}"
  })
  apis = ["run.googleapis.com", "sqladmin.googleapis.com", "secretmanager.googleapis.com", "compute.googleapis.com",
  "servicenetworking.googleapis.com", "cloudscheduler.googleapis.com", "aiplatform.googleapis.com", "storage.googleapis.com"]
}

resource "google_project_service" "apis" {
  for_each           = toset(local.apis)
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------- network (private services access for Cloud SQL)
resource "google_compute_network" "vpc" {
  name                    = "${var.name}-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "run" {
  name                     = "${var.name}-run"
  network                  = google_compute_network.vpc.id
  region                   = var.region
  ip_cidr_range            = "10.20.0.0/24"
  private_ip_google_access = true
}

resource "google_compute_global_address" "sql_range" {
  name          = "${var.name}-sql-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 20
  network       = google_compute_network.vpc.id
}

resource "google_service_networking_connection" "sql" {
  network                 = google_compute_network.vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.sql_range.name]
}

# ---------------------------------------------------------------- Cloud SQL for PostgreSQL (private IP, TLS only)
resource "google_sql_database_instance" "db" {
  name                = "${var.name}-pg"
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = var.deletion_protection
  depends_on          = [google_service_networking_connection.sql]

  settings {
    tier              = var.db_tier
    edition           = "ENTERPRISE"
    availability_type = var.db_high_availability ? "REGIONAL" : "ZONAL"
    disk_autoresize   = true
    user_labels       = local.labels

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.vpc.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      backup_retention_settings { retained_backups = 14 }
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    insights_config { query_insights_enabled = true }
  }
}

resource "google_sql_database" "app" {
  name     = "lodestar"
  instance = google_sql_database_instance.db.name
}

resource "random_password" "db" { # lodestar_app, the application login
  length  = 32
  special = false
}

resource "random_password" "db_admin" {
  length  = 32
  special = false
}

# Administrator login, used only by the db-migrate job. Cloud SQL makes users created through its API members of
# cloudsqlsuperuser, so the application login is NOT created here: `lodestar db-migrate` creates lodestar_app as a
# plain role with SELECT, INSERT, UPDATE, DELETE on the lodestar tables and nothing else.
resource "google_sql_user" "admin" {
  name     = "lodestar_admin"
  instance = google_sql_database_instance.db.name
  password = random_password.db_admin.result
}

# Deployments made before v2.6 created lodestar_app here. Terraform forgets it without deleting it, and db-migrate
# takes it over (see docs/DEPLOY_GCP.md, "Upgrading from 2.5").
removed {
  from = google_sql_user.app
  lifecycle {
    destroy = false
  }
}

# ---------------------------------------------------------------- Cloud Storage (drops + reports), never public
resource "google_storage_bucket" "data" {
  name                        = "${var.project_id}-${var.name}-data"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.labels
  versioning { enabled = true }
  lifecycle_rule {
    condition {
      age            = 90
      matches_prefix = ["drops/"]
    }
    action { type = "Delete" }
  }
  lifecycle_rule {
    condition { num_newer_versions = 5 }
    action { type = "Delete" }
  }
  depends_on = [google_project_service.apis]
}

# ---------------------------------------------------------------- identity (one service account, least privilege)
resource "google_service_account" "app" {
  account_id   = "${var.name}-app"
  display_name = "LODESTAR API and pipeline"
}

resource "google_service_account" "migrator" {
  account_id   = "${var.name}-migrate"
  display_name = "LODESTAR database migrations (administrator login)"
}

resource "google_service_account" "invoker" {
  account_id   = "${var.name}-scheduler"
  display_name = "LODESTAR Cloud Scheduler invoker"
}

resource "google_storage_bucket_iam_member" "app_objects" {
  bucket = google_storage_bucket.data.name
  role   = "roles/storage.objectUser"
  member = google_service_account.app.member
}

resource "google_project_iam_member" "app_vertex" {
  count   = var.llm_provider == "vertex" ? 1 : 0
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = google_service_account.app.member
}

# ---------------------------------------------------------------- Secret Manager (values added by deploy.sh, not Terraform)
resource "google_secret_manager_secret" "app" {
  for_each  = local.app_secrets
  secret_id = local.secret_id[each.value]
  labels    = local.labels
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "db_password" {
  secret      = google_secret_manager_secret.app["LODESTAR_DB_PASSWORD"].id
  secret_data = random_password.db.result
}

# The administrator password, readable by the db-migrate job's service account only.
resource "google_secret_manager_secret" "db_admin" {
  secret_id = "${var.name}-lodestar-db-admin-password"
  labels    = local.labels
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "db_admin" {
  secret      = google_secret_manager_secret.db_admin.id
  secret_data = random_password.db_admin.result
}

resource "google_secret_manager_secret_iam_member" "migrator" {
  for_each = {
    admin = google_secret_manager_secret.db_admin.id
    app   = google_secret_manager_secret.app["LODESTAR_DB_PASSWORD"].id
  }
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.migrator.member
}

resource "google_secret_manager_secret_iam_member" "app" {
  for_each  = local.app_secrets
  secret_id = google_secret_manager_secret.app[each.value].id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.app.member
}

# ---------------------------------------------------------------- Cloud Run: API service
resource "google_cloud_run_v2_service" "api" {
  name                = "${var.name}-api"
  location            = var.region
  ingress             = var.domain == "" ? "INGRESS_TRAFFIC_ALL" : "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  deletion_protection = var.deletion_protection
  labels              = local.labels
  depends_on          = [google_secret_manager_secret_iam_member.app, google_secret_manager_secret_version.db_password]

  template {
    service_account                  = google_service_account.app.email
    max_instance_request_concurrency = 40
    scaling {
      min_instance_count = var.api_min_instances
      max_instance_count = var.api_max_instances
    }
    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.vpc.id
        subnetwork = google_compute_subnetwork.run.id
      }
    }

    containers {
      image   = var.image
      command = ["python", "-m", "lodestar", "serve", "--host", "0.0.0.0", "--port", "8080", "--forwarded-allow-ips", "*"]
      ports { container_port = 8080 }
      resources {
        limits            = { cpu = "1", memory = "1Gi" }
        cpu_idle          = true
        startup_cpu_boost = true
      }
      dynamic "env" {
        for_each = local.env
        content {
          name  = env.key
          value = env.value
        }
      }
      dynamic "env" {
        for_each = local.app_secrets
        content {
          name  = "${env.value}_FILE"
          value = "/run/secrets/${local.secret_id[env.value]}/value"
        }
      }
      dynamic "volume_mounts" {
        for_each = local.app_secrets
        content {
          name       = local.secret_id[volume_mounts.value]
          mount_path = "/run/secrets/${local.secret_id[volume_mounts.value]}"
        }
      }
      startup_probe {
        http_get { path = "/healthz" }
        period_seconds    = 5
        failure_threshold = 30
      }
      liveness_probe {
        http_get { path = "/healthz" }
        period_seconds = 30
      }
    }

    dynamic "volumes" {
      for_each = local.app_secrets
      content {
        name = local.secret_id[volumes.value]
        secret {
          secret = google_secret_manager_secret.app[volumes.value].secret_id
          items {
            version = "latest"
            path    = "value"
            mode    = 256 # 0400
          }
        }
      }
    }
  }
}

# The API does its own authentication (API keys, OIDC sessions, signed webhooks), so Cloud Run lets callers reach it.
# With a domain set, Cloud Run's ingress setting accepts traffic only from the load balancer below.
resource "google_cloud_run_v2_service_iam_member" "public" {
  name     = google_cloud_run_v2_service.api.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "allUsers"
}

# ---------------------------------------------------------------- Cloud Run job + Cloud Scheduler: the pipeline
resource "google_cloud_run_v2_job" "pipeline" {
  name                = "${var.name}-pipeline"
  location            = var.region
  deletion_protection = var.deletion_protection
  labels              = local.labels
  depends_on          = [google_secret_manager_secret_iam_member.app, google_secret_manager_secret_version.db_password]

  template {
    task_count = 1
    template {
      service_account = google_service_account.app.email
      max_retries     = 1
      timeout         = "1800s"
      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = google_compute_network.vpc.id
          subnetwork = google_compute_subnetwork.run.id
        }
      }
      containers {
        image   = var.image
        command = ["python", "-m", "lodestar", "schedule", "--once"]
        resources { limits = { cpu = "1", memory = "2Gi" } }
        dynamic "env" {
          for_each = local.env
          content {
            name  = env.key
            value = env.value
          }
        }
        dynamic "env" {
          for_each = local.app_secrets
          content {
            name  = "${env.value}_FILE"
            value = "/run/secrets/${local.secret_id[env.value]}/value"
          }
        }
        dynamic "volume_mounts" {
          for_each = local.app_secrets
          content {
            name       = local.secret_id[volume_mounts.value]
            mount_path = "/run/secrets/${local.secret_id[volume_mounts.value]}"
          }
        }
      }
      dynamic "volumes" {
        for_each = local.app_secrets
        content {
          name = local.secret_id[volumes.value]
          secret {
            secret = google_secret_manager_secret.app[volumes.value].secret_id
            items {
              version = "latest"
              path    = "value"
              mode    = 256
            }
          }
        }
      }
    }
  }
}

# ---------------------------------------------------------------- Cloud Run job: schema and application login
# deploy.sh runs it before every rollout: `gcloud run jobs execute <name>-db-migrate --wait`. It applies the schema
# as lodestar_admin and creates or updates lodestar_app; the API and the pipeline refuse to run on an older schema.
resource "google_cloud_run_v2_job" "migrate" {
  name                = "${var.name}-db-migrate"
  location            = var.region
  deletion_protection = var.deletion_protection
  labels              = local.labels
  depends_on = [google_secret_manager_secret_iam_member.migrator, google_secret_manager_secret_version.db_admin,
  google_secret_manager_secret_version.db_password, google_sql_user.admin, google_sql_database.app]

  template {
    task_count = 1
    template {
      service_account = google_service_account.migrator.email
      max_retries     = 1
      timeout         = "600s"
      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = google_compute_network.vpc.id
          subnetwork = google_compute_subnetwork.run.id
        }
      }
      containers {
        image   = var.image
        command = ["python", "-m", "lodestar", "db-migrate"]
        resources { limits = { cpu = "1", memory = "1Gi" } }
        dynamic "env" {
          for_each = merge(local.env, {
            LODESTAR_DB_ADMIN_USER          = google_sql_user.admin.name
            LODESTAR_DB_ADMIN_PASSWORD_FILE = "/run/secrets/db-admin/value"
            LODESTAR_DB_PASSWORD_FILE       = "/run/secrets/db-app/value"
          })
          content {
            name  = env.key
            value = env.value
          }
        }
        volume_mounts {
          name       = "db-admin"
          mount_path = "/run/secrets/db-admin"
        }
        volume_mounts {
          name       = "db-app"
          mount_path = "/run/secrets/db-app"
        }
      }
      volumes {
        name = "db-admin"
        secret {
          secret = google_secret_manager_secret.db_admin.secret_id
          items {
            version = "latest"
            path    = "value"
            mode    = 256
          }
        }
      }
      volumes {
        name = "db-app"
        secret {
          secret = google_secret_manager_secret.app["LODESTAR_DB_PASSWORD"].secret_id
          items {
            version = "latest"
            path    = "value"
            mode    = 256
          }
        }
      }
    }
  }
}

resource "google_cloud_run_v2_job_iam_member" "invoker" {
  name     = google_cloud_run_v2_job.pipeline.name
  location = var.region
  role     = "roles/run.invoker"
  member   = google_service_account.invoker.member
}

resource "google_cloud_scheduler_job" "pipeline" {
  name             = "${var.name}-pipeline"
  region           = var.region
  schedule         = var.schedule
  time_zone        = "Etc/UTC"
  attempt_deadline = "60s"
  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/projects/${var.project_id}/locations/${var.region}/jobs/${google_cloud_run_v2_job.pipeline.name}:run"
    oauth_token { service_account_email = google_service_account.invoker.email }
  }
  depends_on = [google_cloud_run_v2_job_iam_member.invoker]
}

# ---------------------------------------------------------------- optional: HTTPS load balancer + Cloud Armor
resource "google_compute_security_policy" "edge" {
  count = var.domain == "" ? 0 : 1
  name  = "${var.name}-edge"

  dynamic "rule" {
    for_each = contains(var.allowed_source_ranges, "*") ? [] : [1]
    content {
      priority    = 50
      action      = "deny(403)"
      description = "Only the allowed client ranges"
      match {
        expr { expression = "!(${join(" || ", [for r in var.allowed_source_ranges : "inIpRange(origin.ip, '${r}')"])})" }
      }
    }
  }

  rule {
    priority    = 100
    action      = "deny(403)"
    description = "OWASP SQL injection and XSS signatures"
    match {
      expr { expression = "evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1}) || evaluatePreconfiguredWaf('xss-v33-stable', {'sensitivity': 1})" }
    }
  }
  rule {
    priority    = 200
    action      = "throttle"
    description = "Sign-in brute force: 20 requests a minute per client IP"
    match {
      expr { expression = "request.path.startsWith('/login') || request.path.startsWith('/auth/')" }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 20
        interval_sec = 60
      }
    }
  }
  rule {
    priority    = 300
    action      = "throttle"
    description = "Overall: 600 requests a minute per client IP"
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = ["*"] }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 600
        interval_sec = 60
      }
    }
  }
  rule {
    priority    = 2147483647
    action      = "allow"
    description = "Default allow (the rules above deny or throttle)"
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = ["*"] }
    }
  }
}

resource "google_compute_region_network_endpoint_group" "api" {
  count                 = var.domain == "" ? 0 : 1
  name                  = "${var.name}-api-neg"
  region                = var.region
  network_endpoint_type = "SERVERLESS"
  cloud_run { service = google_cloud_run_v2_service.api.name }
}

resource "google_compute_backend_service" "api" {
  count                 = var.domain == "" ? 0 : 1
  name                  = "${var.name}-api"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  security_policy       = google_compute_security_policy.edge[0].id
  log_config {
    enable      = true
    sample_rate = 1
  }
  backend { group = google_compute_region_network_endpoint_group.api[0].id }
}

resource "google_compute_url_map" "api" {
  count           = var.domain == "" ? 0 : 1
  name            = "${var.name}-api"
  default_service = google_compute_backend_service.api[0].id
}

resource "google_compute_managed_ssl_certificate" "api" {
  count = var.domain == "" ? 0 : 1
  name  = "${var.name}-api"
  managed { domains = [var.domain] }
}

resource "google_compute_ssl_policy" "modern" {
  count           = var.domain == "" ? 0 : 1
  name            = "${var.name}-tls12"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
}

resource "google_compute_target_https_proxy" "api" {
  count            = var.domain == "" ? 0 : 1
  name             = "${var.name}-api"
  url_map          = google_compute_url_map.api[0].id
  ssl_certificates = [google_compute_managed_ssl_certificate.api[0].id]
  ssl_policy       = google_compute_ssl_policy.modern[0].id
}

resource "google_compute_global_address" "api" {
  count = var.domain == "" ? 0 : 1
  name  = "${var.name}-api"
}

resource "google_compute_global_forwarding_rule" "api" {
  count                 = var.domain == "" ? 0 : 1
  name                  = "${var.name}-api"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_address            = google_compute_global_address.api[0].id
  port_range            = "443"
  target                = google_compute_target_https_proxy.api[0].id
}
