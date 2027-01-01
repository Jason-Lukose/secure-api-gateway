# Checked without any cloud:  terraform init -backend=false && terraform test

mock_provider "google" {}

# The provider checks the form of an account name, so the mock needs real-looking
# ones: one per program, or a mix-up between them could not be seen.
override_resource {
  target = google_service_account.program["gateway"]
  values = {
    name  = "projects/example-project/serviceAccounts/gw-gateway@example-project.iam.gserviceaccount.com"
    email = "gw-gateway@example-project.iam.gserviceaccount.com"
  }
}
override_resource {
  target = google_service_account.program["console"]
  values = {
    name  = "projects/example-project/serviceAccounts/gw-console@example-project.iam.gserviceaccount.com"
    email = "gw-console@example-project.iam.gserviceaccount.com"
  }
}
override_resource {
  target = google_service_account.program["worker"]
  values = {
    name  = "projects/example-project/serviceAccounts/gw-worker@example-project.iam.gserviceaccount.com"
    email = "gw-worker@example-project.iam.gserviceaccount.com"
  }
}
override_resource {
  target = google_service_account.program["database"]
  values = {
    name  = "projects/example-project/serviceAccounts/gw-database@example-project.iam.gserviceaccount.com"
    email = "gw-database@example-project.iam.gserviceaccount.com"
  }
}
override_resource {
  target = google_service_account.program["migrations"]
  values = {
    name  = "projects/example-project/serviceAccounts/gw-migrations@example-project.iam.gserviceaccount.com"
    email = "gw-migrations@example-project.iam.gserviceaccount.com"
  }
}

override_resource {
  target = google_service_account.deploy
  values = {
    name  = "projects/example-project/serviceAccounts/gw-deploy@example-project.iam.gserviceaccount.com"
    email = "gw-deploy@example-project.iam.gserviceaccount.com"
  }
}

variables {
  project_id           = "example-project"
  project_number       = "123456789012"
  billing_account      = "000000-000000-000000"
  github_repository_id = "1111111111"
  github_owner_id      = "2222222"
  laptop_user          = "owner@example.com"
}

run "only_one_person_borrows_the_deploy_account" {
  command = apply

  assert {
    condition = (google_service_account_iam_member.laptop.member == "user:owner@example.com" &&
      google_service_account_iam_member.laptop.role == "roles/iam.serviceAccountTokenCreator" &&
    google_service_account_iam_member.laptop.service_account_id == google_service_account.deploy.name)
    error_message = "One named person may borrow the deploy account, and no other account."
  }
}

run "budget_alert" {
  command = plan

  assert {
    condition     = google_billing_budget.alert.amount[0].specified_amount[0].units == "1"
    error_message = "A budget of 1 by default."
  }
  assert {
    condition     = toset([for r in google_billing_budget.alert.threshold_rules : r.threshold_percent]) == toset([0.5, 0.9, 1.0])
    error_message = "Alerts at 50, 90, and 100 percent."
  }
  assert {
    condition     = google_billing_budget.alert.budget_filter[0].projects == toset(["projects/123456789012"])
    error_message = "The budget watches this project."
  }
}

run "only_this_repository_and_main" {
  command = plan

  assert {
    condition = alltrue([for part in [
      "assertion.repository_id == '1111111111'",
      "assertion.repository_owner_id == '2222222'",
      "assertion.ref == 'refs/heads/main'",
      "assertion.event_name == 'workflow_dispatch'",
      "assertion.environment == 'demo'",
      "assertion.workflow_ref.endsWith('/.github/workflows/deploy.yml@refs/heads/main')",
    ] : contains(split(" && ", google_iam_workload_identity_pool_provider.github.attribute_condition), part)])
    error_message = "The trust must name the repository ID, owner ID, main, the workflow, and the environment."
  }
  # A condition joined with "or" would let any one part be enough.
  assert {
    condition     = !strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "||")
    error_message = "Every part of the condition must hold."
  }
  assert {
    condition     = google_iam_workload_identity_pool_provider.github.oidc[0].issuer_uri == "https://token.actions.githubusercontent.com"
    error_message = "Only GitHub's issuer."
  }
}

run "each_account_reads_only_its_own_secret" {
  command = apply

  assert {
    condition     = toset(keys(google_secret_manager_secret_iam_member.own)) == toset(["gateway", "console", "worker", "database", "migrations"])
    error_message = "Five programs."
  }
  assert {
    condition = alltrue([for k, m in google_secret_manager_secret_iam_member.own :
      m.secret_id == "gw-${k}" && m.role == "roles/secretmanager.secretAccessor" &&
    m.member == "serviceAccount:${google_service_account.program[k].email}" && google_service_account.program[k].account_id == "gw-${k}"])
    error_message = "Each account may read its own secret and no other."
  }
  assert {
    condition     = toset(keys(google_secret_manager_secret_iam_member.deploy_reads)) == toset(["database", "gateway"])
    error_message = "The deploy account reads only the two secrets it builds others from."
  }
  assert {
    condition = alltrue([for r in google_project_iam_member.deploy :
    !contains(["roles/owner", "roles/editor"], r.role) && !strcontains(r.role, "secretmanager") && !strcontains(r.role, "iam.") && !strcontains(r.role, "resourcemanager")])
    error_message = "No project-wide secret, IAM, owner, or editor role."
  }
}

run "state_and_images" {
  command = plan

  assert {
    condition = alltrue([for b in google_storage_bucket.state :
    b.location == "US-CENTRAL1" && b.uniform_bucket_level_access && b.public_access_prevention == "enforced" && b.versioning[0].enabled && length(b.lifecycle_rule) == 2])
    error_message = "State: US region, uniform access, never public, versioned, old versions removed."
  }
  assert {
    condition     = google_artifact_registry_repository.images.cleanup_policy_dry_run == false && length(google_artifact_registry_repository.images.cleanup_policies) == 2
    error_message = "Old images are removed."
  }
}
