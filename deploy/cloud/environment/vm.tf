# Accepted: our own disk key (Cloud KMS) costs money. Google encrypts anyway.
#trivy:ignore:GCP-0033
resource "google_compute_instance" "database" {
  name                      = "gateway-database"
  zone                      = local.zone
  machine_type              = "e2-micro" # the free one
  deletion_protection       = false      # destroy must work
  allow_stopping_for_update = true

  boot_disk {
    auto_delete = true
    initialize_params {
      image = "projects/cos-cloud/global/images/family/cos-stable"
      type  = "pd-standard"
      size  = 30 # the free amount
    }
  }

  # No access_config block: the VM gets no public address (T-83).
  network_interface {
    subnetwork = google_compute_subnetwork.main.id
    network_ip = google_compute_address.vm.address
  }

  service_account {
    email  = local.accounts.database
    scopes = ["cloud-platform"] # what it may do is set by its roles
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    enable-oslogin         = "TRUE"
    block-project-ssh-keys = "TRUE"
  }

  # A changed script makes a new VM. Certificates are public, so they are here.
  metadata_startup_script = templatefile("${path.module}/startup.sh.tftpl", {
    secret_version = "${local.secrets.database}/versions/${google_secret_manager_secret_version.database.version}"
    ip             = local.vm_ip
    registry_host  = "${var.region}-docker.pkg.dev"
    images         = local.vm_images
    ca_pem         = tls_self_signed_cert.ca.cert_pem
    server_pem     = tls_locally_signed_cert.server.cert_pem
  })

  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.database]
  }
}

# Terraform cannot see when the containers on the VM answer, so wait a while
# before the first database job. If that was too short, run apply again.
resource "terraform_data" "database_boot" {
  triggers_replace = google_compute_instance.database.instance_id
  provisioner "local-exec" {
    command = "sleep 180"
  }
}
