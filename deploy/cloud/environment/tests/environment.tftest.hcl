# The important rules of the demo environment, checked without any cloud:
#   terraform init -backend=false && terraform test

mock_provider "google" {}
mock_provider "random" {}
mock_provider "tls" {}

variables {
  project_id         = "example-project"
  project_number     = "123456789012"
  image_tag          = "test"
  oidc_client_id     = "example-id"
  oidc_client_secret = "example-value"
}

run "vm_is_free_and_private" {
  command = plan

  assert {
    condition     = length(google_compute_instance.database.network_interface[0].access_config) == 0
    error_message = "The VM must have no public address."
  }
  assert {
    condition     = google_compute_instance.database.machine_type == "e2-micro"
    error_message = "Only e2-micro is free."
  }
  assert {
    condition     = google_compute_instance.database.boot_disk[0].initialize_params[0].type == "pd-standard" && google_compute_instance.database.boot_disk[0].initialize_params[0].size <= 30
    error_message = "Free disk: pd-standard, 30 GB or less."
  }
  assert {
    condition     = contains(["us-central1", "us-east1", "us-west1"], trimsuffix(google_compute_instance.database.zone, "-a"))
    error_message = "The free VM exists only in three US regions."
  }
  assert {
    condition     = google_compute_instance.database.deletion_protection == false
    error_message = "Destroy must work."
  }
}

run "firewall_lets_only_the_subnet_in" {
  command = plan

  assert {
    condition     = google_compute_firewall.database.source_ranges == toset([google_compute_subnetwork.main.ip_cidr_range])
    error_message = "Database ports are open to the Cloud Run subnet only."
  }
  assert {
    condition     = toset(flatten([for a in google_compute_firewall.database.allow : a.ports])) == toset(["5432", "6379", "9444"])
    error_message = "Exactly the three ports."
  }
  assert {
    condition     = length(google_compute_firewall.iap_ssh) == 0
    error_message = "SSH is off by default."
  }
  assert {
    condition     = google_compute_firewall.deny_all.priority > google_compute_firewall.database.priority && length(google_compute_firewall.deny_all.deny) == 1
    error_message = "Everything else is refused."
  }
}

run "ssh_only_through_iap" {
  command = plan
  variables {
    ssh_through_iap = true
  }
  assert {
    condition     = google_compute_firewall.iap_ssh[0].source_ranges == toset(["35.235.240.0/20"])
    error_message = "SSH only from Identity-Aware Proxy."
  }
}

run "each_program_uses_its_own_account_and_secret" {
  command = plan

  assert {
    condition     = google_cloud_run_v2_service.gateway.template[0].service_account == "gw-gateway@example-project.iam.gserviceaccount.com" && google_cloud_run_v2_service.gateway.template[0].volumes[0].secret[0].secret == "gw-gateway"
    error_message = "Gateway: own account, own secret."
  }
  assert {
    condition     = google_cloud_run_v2_service.console.template[0].service_account == "gw-console@example-project.iam.gserviceaccount.com" && google_cloud_run_v2_service.console.template[0].volumes[0].secret[0].secret == "gw-console"
    error_message = "Console: own account, own secret."
  }
  assert {
    condition     = google_cloud_run_v2_worker_pool.webhooks.template[0].service_account == "gw-worker@example-project.iam.gserviceaccount.com" && google_cloud_run_v2_worker_pool.webhooks.template[0].volumes[0].secret[0].secret == "gw-worker"
    error_message = "Worker: own account, own secret."
  }
  assert {
    condition = alltrue([for j in [google_cloud_run_v2_job.migrate, google_cloud_run_v2_job.routes] :
    j.template[0].template[0].service_account == "gw-migrations@example-project.iam.gserviceaccount.com" && j.template[0].template[0].volumes[0].secret[0].secret == "gw-migrations"])
    error_message = "Jobs: own account, own secret."
  }
  assert {
    condition     = google_compute_instance.database.service_account[0].email == "gw-database@example-project.iam.gserviceaccount.com"
    error_message = "VM: own account."
  }
}

run "secrets_are_write_only" {
  command = plan

  assert {
    condition = alltrue([for v in [
      google_secret_manager_secret_version.database, google_secret_manager_secret_version.gateway,
      google_secret_manager_secret_version.worker, google_secret_manager_secret_version.console,
      google_secret_manager_secret_version.migrations,
    ] : v.secret_data == null && v.secret_data_wo_version == "1"])
    error_message = "Secret values go in through secret_data_wo only."
  }
  assert {
    condition = alltrue([for c in [tls_self_signed_cert.ca, tls_cert_request.server, tls_cert_request.client] :
    c.private_key_pem == null && c.private_key_pem_wo_version == 1])
    error_message = "Private keys go in through write-only arguments only."
  }
  assert {
    condition     = tls_locally_signed_cert.server.ca_private_key_pem == null && tls_locally_signed_cert.client.ca_private_key_pem == null
    error_message = "The authority's key goes in through a write-only argument only."
  }
}

run "cloud_run_is_small_and_private_traffic_only_goes_to_the_vm" {
  command = plan

  assert {
    condition     = google_cloud_run_v2_service.gateway.template[0].scaling[0].max_instance_count <= 2 && google_cloud_run_v2_service.console.template[0].scaling[0].max_instance_count <= 1
    error_message = "Small maximum of instances."
  }
  assert {
    condition     = google_cloud_run_v2_service.gateway.template[0].scaling[0].min_instance_count == 0 && google_cloud_run_v2_service.console.template[0].scaling[0].min_instance_count == 0
    error_message = "Zero instances when idle."
  }
  assert {
    condition     = google_cloud_run_v2_worker_pool.webhooks.scaling[0].manual_instance_count == 1
    error_message = "One worker."
  }
  assert {
    condition     = google_cloud_run_v2_service.gateway.template[0].containers[0].resources[0].cpu_idle == false
    error_message = "The gateway is billed by instance."
  }
  assert {
    condition     = one([for e in google_cloud_run_v2_service.gateway.template[0].containers[0].env : e.value if e.name == "GATEWAY_ALLOW_PRIVATE"]) == "${google_compute_address.vm.address}/32:9444"
    error_message = "The allow-list is the VM's port 9444 and nothing else."
  }
  assert {
    condition = alltrue([for a in [
      google_cloud_run_v2_service.gateway.template[0].vpc_access[0], google_cloud_run_v2_service.console.template[0].vpc_access[0],
      google_cloud_run_v2_worker_pool.webhooks.template[0].vpc_access[0],
    ] : a.egress == "PRIVATE_RANGES_ONLY"])
    error_message = "Only private addresses go through the VPC: there is no paid NAT."
  }
  assert {
    condition = alltrue([for d in [
      google_cloud_run_v2_service.gateway.deletion_protection, google_cloud_run_v2_service.console.deletion_protection,
      google_cloud_run_v2_worker_pool.webhooks.deletion_protection, google_cloud_run_v2_job.migrate.deletion_protection,
      google_cloud_run_v2_job.routes.deletion_protection,
    ] : d == false])
    error_message = "Destroy must work."
  }
  assert {
    condition     = toset(keys(google_cloud_run_v2_service_iam_member.public)) == toset(["gateway", "console"])
    error_message = "Only the gateway and the console are public."
  }
}

run "paid_region_is_refused" {
  command = plan
  variables {
    region = "europe-west1"
  }
  expect_failures = [var.region]
}
