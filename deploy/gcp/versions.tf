terraform {
  required_version = ">= 1.6"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 6.10, < 8.0" }
    random = { source = "hashicorp/random", version = ">= 3.6" }
  }
  # Keep state in an encrypted, access-controlled bucket: it holds the generated database password.
  # backend "gcs" { bucket = "<state-bucket>"  prefix = "lodestar" }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
