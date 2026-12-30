terraform {
  required_version = "~> 1.17.3"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "8.12.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "4.4.2"
    }
  }
  # The bucket comes from -backend-config="bucket=PROJECT-tfstate-environment".
  backend "gcs" {
    prefix = "environment"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
