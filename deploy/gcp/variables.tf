variable "project_id" {
  type        = string
  description = "Google Cloud project to deploy into."
}

variable "region" {
  type        = string
  default     = "europe-west2"
  description = "Region for Cloud Run, Cloud SQL and the bucket."
}

variable "name" {
  type        = string
  default     = "lodestar"
  description = "Prefix for every resource."
}

variable "image" {
  type        = string
  description = "Container image, pinned by digest: <region>-docker.pkg.dev/<project>/lodestar/lodestar@sha256:..."
}

variable "llm_provider" {
  type        = string
  default     = "vertex"
  description = "none | vertex | anthropic. vertex keeps model traffic inside Google Cloud and needs no API key."
  validation {
    condition     = contains(["none", "vertex", "anthropic"], var.llm_provider)
    error_message = "llm_provider must be none, vertex or anthropic."
  }
}

variable "vertex_region" {
  type        = string
  default     = "global"
  description = "Vertex AI region for Claude (global, or a regional endpoint such as europe-west1)."
}

variable "db_tier" {
  type        = string
  default     = "db-custom-2-7680"
  description = "Cloud SQL machine tier."
}

variable "db_high_availability" {
  type        = bool
  default     = true
  description = "Regional (HA) Cloud SQL instance."
}

variable "api_min_instances" {
  type    = number
  default = 1
}

variable "api_max_instances" {
  type    = number
  default = 6
}

variable "schedule" {
  type        = string
  default     = "*/15 * * * *"
  description = "Cron schedule for the pipeline job (Cloud Scheduler)."
}

variable "domain" {
  type        = string
  default     = ""
  description = "If set, the API is published only through an external HTTPS load balancer with a Google-managed certificate and Cloud Armor; Cloud Run accepts no direct internet traffic."
}

variable "allowed_source_ranges" {
  type        = list(string)
  default     = ["*"]
  description = "Client IP ranges Cloud Armor lets through (up to 5 CIDRs, e.g. your corporate egress); [\"*\"] = anyone."
  validation {
    condition     = contains(var.allowed_source_ranges, "*") || length(var.allowed_source_ranges) <= 5
    error_message = "Cloud Armor expressions take at most 5 ranges; use [\"*\"] or 5 CIDRs or fewer."
  }
}

variable "deletion_protection" {
  type    = bool
  default = true
}

variable "extra_env" {
  type        = map(string)
  default     = {}
  description = "Plain settings for your connectors and SSO, e.g. { OIDC_ISSUER = \"https://login.example.com\" }. Never secrets."
}

variable "extra_secrets" {
  type        = list(string)
  default     = []
  description = "Names of secret settings (e.g. OIDC_CLIENT_SECRET). Each gets a Secret Manager secret, mounted as a file and read through NAME_FILE. Add a version before applying."
}
