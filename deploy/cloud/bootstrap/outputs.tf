output "console_redirect_url" {
  description = "Enter this in Google's OAuth client as the authorized redirect URI."
  value       = "https://console-${var.project_number}.${var.region}.run.app/auth/callback"
}

output "github_variables" {
  description = "Set these as variables of the GitHub repository. None is a secret."
  value = {
    GCP_PROJECT_ID        = var.project_id
    GCP_PROJECT_NUMBER    = var.project_number
    GCP_REGION            = var.region
    GCP_WORKLOAD_PROVIDER = google_iam_workload_identity_pool_provider.github.name
    GCP_DEPLOY_ACCOUNT    = google_service_account.deploy.email
  }
}
