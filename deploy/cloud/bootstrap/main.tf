# Applied once by the owner with a short-lived login. It stays between demos, and
# everything in it is free. It also holds every access right: the GitHub identity
# can start the demo, but it cannot give rights to anyone.

locals {
  # One identity for each program, and one secret for each.
  programs = {
    gateway    = "Gateway"
    console    = "Console"
    worker     = "Webhook worker"
    database   = "Database VM"
    migrations = "Database jobs (gatewayctl)"
  }
}

resource "google_project_service" "needed" {
  for_each = toset([
    "artifactregistry.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "sts.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
  depends_on         = [google_billing_budget.alert]
}

# Google makes a default account for VMs that can often edit the whole project.
# Nothing here uses it.
resource "google_project_default_service_accounts" "off" {
  project        = var.project_id
  action         = "DISABLE"
  restore_policy = "NONE"
  depends_on     = [google_project_service.needed]
}

# Terraform state. Two buckets, so that GitHub cannot read or change the state of
# this folder.
# Accepted: a key of our own (Cloud KMS) costs money. Google encrypts anyway.
#trivy:ignore:GCP-0066
resource "google_storage_bucket" "state" {
  for_each                    = toset(["bootstrap", "environment"])
  name                        = "${var.project_id}-tfstate-${each.value}"
  location                    = upper(var.region)
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      num_newer_versions = 10
      with_state         = "ARCHIVED"
    }
  }
  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      days_since_noncurrent_time = 30
      with_state                 = "ARCHIVED"
    }
  }
  soft_delete_policy {
    retention_duration_seconds = 0 # versioning already keeps old copies
  }

  depends_on = [google_project_service.needed]
}

resource "google_artifact_registry_repository" "images" {
  repository_id = "gateway"
  location      = var.region
  format        = "DOCKER"
  description   = "Images of the demo. Must stay under the free 0.5 GB."

  # A version goes only when it is older than a day and not among the newest two.
  cleanup_policy_dry_run = false
  cleanup_policies {
    id     = "delete-old"
    action = "DELETE"
    condition {
      tag_state  = "ANY"
      older_than = "86400s"
    }
  }
  cleanup_policies {
    id     = "keep-newest"
    action = "KEEP"
    most_recent_versions {
      keep_count = 2
    }
  }
  vulnerability_scanning_config {
    enablement_config = "DISABLED" # charged per image; we scan before the push
  }

  depends_on = [google_project_service.needed]
}

resource "google_service_account" "program" {
  for_each     = local.programs
  account_id   = "gw-${each.key}"
  display_name = each.value
  depends_on   = [google_project_service.needed]
}

# Empty secrets cost nothing. The environment adds one version to each, and
# removes it again.
resource "google_secret_manager_secret" "program" {
  for_each  = local.programs
  secret_id = "gw-${each.key}"
  replication {
    auto {}
  }
  depends_on = [google_project_service.needed]
}

# Each program may read its own secret and no other.
resource "google_secret_manager_secret_iam_member" "own" {
  for_each  = local.programs
  secret_id = google_secret_manager_secret.program[each.key].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.program[each.key].email}"
}

# The VM downloads its images. Cloud Run does so with Google's own account.
resource "google_artifact_registry_repository_iam_member" "vm" {
  repository = google_artifact_registry_repository.images.name
  location   = var.region
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.program["database"].email}"
}
