variable "project_id" {
  description = "ID of the Google Cloud project. It holds nothing but this demo."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "Not a valid project ID."
  }
}

variable "project_number" {
  description = "Number of the same project."
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.project_number))
    error_message = "Digits only."
  }
}

variable "billing_account" {
  description = "ID of the billing account, such as 000000-000000-000000."
  type        = string
  validation {
    condition     = can(regex("^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", var.billing_account))
    error_message = "Must look like 000000-000000-000000."
  }
}

variable "budget_amount" {
  description = "Monthly budget in whole units of the billing account's currency. It only sends alerts; it stops nothing."
  type        = number
  default     = 1
  validation {
    condition     = var.budget_amount >= 1 && var.budget_amount == floor(var.budget_amount)
    error_message = "A whole number, 1 or more."
  }
}

variable "region" {
  description = "Only these regions have a free VM and free storage."
  type        = string
  default     = "us-central1"
  validation {
    condition     = contains(["us-central1", "us-east1", "us-west1"], var.region)
    error_message = "Must be us-central1, us-east1, or us-west1."
  }
}

variable "laptop_user" {
  description = "Google account of the person who runs make cloud-up. up.sh fills it in."
  type        = string
  validation {
    condition     = can(regex("^[^@: ]+@[^@: ]+$", var.laptop_user))
    error_message = "Must be a mail address."
  }
}

# Numbers, not names: a name can be registered by someone else after a rename.
variable "github_repository_id" {
  description = "gh api repos/OWNER/REPO --jq .id"
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "Digits only."
  }
}

variable "github_owner_id" {
  description = "gh api repos/OWNER/REPO --jq .owner.id"
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "Digits only."
  }
}
