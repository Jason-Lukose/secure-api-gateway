resource "google_compute_network" "main" {
  name                    = "gateway"
  auto_create_subnetworks = false
}

# Accepted: flow logs are stored and billed by volume. A demo has made-up data
# and lives for hours.
#trivy:ignore:GCP-0029
#trivy:ignore:GCP-0076
resource "google_compute_subnetwork" "main" {
  name          = "gateway"
  network       = google_compute_network.main.id
  region        = var.region
  ip_cidr_range = local.subnet_cidr
  # The VM has no public address. This lets it reach Google's own services.
  private_ip_google_access = true
}

resource "google_compute_address" "vm" {
  name         = "gateway-database"
  region       = var.region
  address_type = "INTERNAL"
  subnetwork   = google_compute_subnetwork.main.id
  address      = local.vm_ip
}

# Google already refuses what no rule allows. This says it where it can be seen.
# The scanner reads "all ports" as open; this rule denies.
#trivy:ignore:GCP-0074
resource "google_compute_firewall" "deny_all" {
  name          = "gateway-deny-all"
  network       = google_compute_network.main.name
  direction     = "INGRESS"
  priority      = 65534
  source_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "database" {
  name                    = "gateway-database"
  network                 = google_compute_network.main.name
  direction               = "INGRESS"
  priority                = 1000
  source_ranges           = [local.subnet_cidr]
  target_service_accounts = [local.accounts.database]
  allow {
    protocol = "tcp"
    ports    = local.vm_ports
  }
}

# Only for debugging, and only from the addresses of Identity-Aware Proxy.
resource "google_compute_firewall" "iap_ssh" {
  count                   = var.ssh_through_iap ? 1 : 0
  name                    = "gateway-iap-ssh"
  network                 = google_compute_network.main.name
  direction               = "INGRESS"
  priority                = 1000
  source_ranges           = ["35.235.240.0/20"]
  target_service_accounts = [local.accounts.database]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
