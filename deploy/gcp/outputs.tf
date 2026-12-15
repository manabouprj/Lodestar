output "api_url" {
  value       = var.domain == "" ? google_cloud_run_v2_service.api.uri : "https://${var.domain}"
  description = "Where the API answers."
}

output "load_balancer_ip" {
  value       = var.domain == "" ? null : google_compute_global_address.api[0].address
  description = "Point the domain's A record here."
}

output "bucket" {
  value       = google_storage_bucket.data.name
  description = "Write source exports to gs://<bucket>/drops/<domain>/; reports land in gs://<bucket>/reports/."
}

output "secrets_to_fill" {
  value       = [for s in local.app_secrets : google_secret_manager_secret.app[s].secret_id if s != "LODESTAR_DB_PASSWORD"]
  description = "Secret Manager secrets that deploy.sh fills (or add versions yourself)."
}

output "migrate_job" {
  value       = google_cloud_run_v2_job.migrate.name
  description = "Run before each rollout: gcloud run jobs execute <job> --region <region> --wait (deploy.sh does)."
}

output "service_account" {
  value = google_service_account.app.email
}
