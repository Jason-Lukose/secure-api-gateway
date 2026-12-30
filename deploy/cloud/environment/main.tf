# Everything here exists only during a demo and is removed by destroy.

locals {
  zone        = "${var.region}-${var.zone_letter}"
  subnet_cidr = "10.8.0.0/24" # Direct VPC egress needs /26 or larger
  vm_ip       = cidrhost(local.subnet_cidr, 2)
  vm_ports    = ["5432", "6379", "9444"] # Postgres, Redis, sample backend

  registry = "${var.region}-docker.pkg.dev/${var.project_id}/gateway"
  # The VM's images have fixed tags, so that a new commit does not replace the VM
  # and with it the database.
  vm_images = {
    postgres      = "${local.registry}/postgres:18.7"
    redis         = "${local.registry}/redis:8.12.2"
    samplebackend = "${local.registry}/samplebackend:demo"
  }
  images = { for n in ["gateway", "webhookworker", "console", "gatewayctl"] : n => "${local.registry}/${n}:${var.image_tag}" }

  # Made by the bootstrap folder.
  accounts = { for n in ["gateway", "console", "worker", "database", "migrations"] : n => "gw-${n}@${var.project_id}.iam.gserviceaccount.com" }
  secrets  = { for n in keys(local.accounts) : n => "projects/${var.project_id}/secrets/gw-${n}" }

  run_host     = "${var.project_number}.${var.region}.run.app"
  console_url  = "https://console-${local.run_host}"
  gateway_url  = "https://gateway-${local.run_host}"
  tenant_hosts = { for t in var.tenants : t => "${t}---gateway-${local.run_host}" }
  backend_url  = "https://${local.vm_ip}:9444"
}
