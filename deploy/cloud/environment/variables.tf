variable "project_id" {
  description = "ID of the Google Cloud project."
  type        = string
}

variable "project_number" {
  description = "Number of the same project. It is part of the public addresses."
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.project_number))
    error_message = "Digits only."
  }
}

variable "region" {
  description = "Only these regions have a free VM."
  type        = string
  default     = "us-central1"
  validation {
    condition     = contains(["us-central1", "us-east1", "us-west1"], var.region)
    error_message = "Must be us-central1, us-east1, or us-west1."
  }
}

variable "zone_letter" {
  description = "Zone of the VM inside the region."
  type        = string
  default     = "a"
  validation {
    condition     = can(regex("^[a-f]$", var.zone_letter))
    error_message = "One letter, a to f."
  }
}

variable "image_tag" {
  description = "Tag of the Cloud Run images, normally the Git commit."
  type        = string
}

variable "secrets_version" {
  description = "Raise by one to make new passwords and certificates. The VM and its database are then made again."
  type        = number
  default     = 1
}

variable "oidc_client_id" {
  description = "Client ID of the OAuth client made by hand in Google's console."
  type        = string
  ephemeral   = true
}

variable "oidc_client_secret" {
  description = "Its secret. Kept only in Secret Manager."
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "tenants" {
  description = "Demo tenants. Each gets its own public host name."
  type        = list(string)
  default     = ["acme", "globex"]
  validation {
    condition     = length(var.tenants) > 0 && alltrue([for t in var.tenants : can(regex("^[a-z][a-z0-9-]{1,20}$", t))])
    error_message = "At least one; lower-case letters, digits, and hyphens."
  }
}

variable "ssh_through_iap" {
  description = "Allow SSH to the VM through Google's Identity-Aware Proxy. Off unless something must be debugged."
  type        = bool
  default     = false
}
