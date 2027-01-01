# GitHub Actions signs in without any key: Google trusts GitHub's signed token,
# but only from one repository, branch, workflow, and environment (T-82).

resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github"
  display_name              = "GitHub Actions"
  depends_on                = [google_project_service.needed]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  display_name                       = "Deploy workflow on main"

  attribute_mapping = {
    "google.subject"          = "assertion.sub"
    "attribute.repository_id" = "assertion.repository_id"
  }
  attribute_condition = join(" && ", [
    "assertion.repository_id == '${var.github_repository_id}'",
    "assertion.repository_owner_id == '${var.github_owner_id}'",
    "assertion.ref == 'refs/heads/main'",
    "assertion.event_name == 'workflow_dispatch'",
    "assertion.environment == 'demo'",
    "assertion.workflow_ref.endsWith('/.github/workflows/deploy.yml@refs/heads/main')",
  ])

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account" "deploy" {
  account_id   = "gw-deploy"
  display_name = "Deploy, from GitHub or a laptop"
  depends_on   = [google_project_service.needed]
}

resource "google_service_account_iam_member" "github" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository_id/${var.github_repository_id}"
}

# The laptop borrows the same rights for an hour at a time, so that only this
# folder needs the owner (S-38). No key file here either.
resource "google_service_account_iam_member" "laptop" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "user:${var.laptop_user}"
}

# What the environment folder needs, and nothing that hands out access: no role
# here can create accounts, keys, or project-wide rights.
resource "google_project_iam_member" "deploy" {
  for_each = toset([
    "roles/compute.instanceAdmin.v1", # the VM
    "roles/compute.networkAdmin",     # network and subnets
    "roles/compute.securityAdmin",    # firewall rules
    "roles/run.admin",                # services, worker pool, jobs, and who may call them
    "roles/serviceusage.serviceUsageConsumer",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.deploy.email}"
}

resource "google_service_account_iam_member" "deploy_runs_as" {
  for_each           = local.programs
  service_account_id = google_service_account.program[each.key].name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.deploy.email}"
}

# Adds and destroys versions, but cannot read them.
resource "google_secret_manager_secret_iam_member" "deploy_versions" {
  for_each  = local.programs
  secret_id = google_secret_manager_secret.program[each.key].secret_id
  role      = "roles/secretmanager.secretVersionManager"
  member    = "serviceAccount:${google_service_account.deploy.email}"
}

# Two it must read: the others are built from them (environment/secrets.tf).
resource "google_secret_manager_secret_iam_member" "deploy_reads" {
  for_each  = toset(["database", "gateway"])
  secret_id = google_secret_manager_secret.program[each.key].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.deploy.email}"
}

resource "google_artifact_registry_repository_iam_member" "deploy" {
  repository = google_artifact_registry_repository.images.name
  location   = var.region
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.deploy.email}"
}

resource "google_storage_bucket_iam_member" "deploy" {
  bucket = google_storage_bucket.state["environment"].name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.deploy.email}"
}
