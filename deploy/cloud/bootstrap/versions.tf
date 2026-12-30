terraform {
  required_version = "~> 1.17.3"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "8.12.0"
    }
  }
  # The state bucket is made by this folder, so the first run keeps its state on
  # the laptop. up.sh then writes backend_override.tf and moves the state there.
}

provider "google" {
  project = var.project_id
  region  = var.region
  # The budget API needs a project to charge its quota to.
  billing_project       = var.project_id
  user_project_override = true
}
