# The budget comes first. Everything else in this folder depends on it.

resource "google_project_service" "budget" {
  service            = "billingbudgets.googleapis.com"
  disable_on_destroy = false
}

resource "google_billing_budget" "alert" {
  billing_account = var.billing_account
  display_name    = "secure-api-gateway demo"

  budget_filter {
    projects        = ["projects/${var.project_number}"]
    calendar_period = "MONTH"
    # Subtract only the free amounts. Otherwise free trial credit would hide the
    # spending, and the alert would come after the trial, when it is too late.
    credit_types_treatment = "INCLUDE_SPECIFIED_CREDITS"
    credit_types           = ["FREE_TIER"]
  }

  amount {
    specified_amount {
      units = tostring(var.budget_amount) # in the account's own currency
    }
  }

  # Mail goes to the billing account's administrators and users.
  dynamic "threshold_rules" {
    for_each = [0.5, 0.9, 1.0]
    content {
      threshold_percent = threshold_rules.value
    }
  }

  depends_on = [google_project_service.budget]
}
