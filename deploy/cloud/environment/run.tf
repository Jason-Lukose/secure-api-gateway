# Our programs on Cloud Run. Each reads one secret, mounted as one file.

# Cloud Run jobs that gatewayctl runs in. Apply waits for each run to succeed.
locals {
  jobs = {
    migrate = {
      args = ["migrate"]
      # Again for a new VM (empty database) and for new code (new migrations).
      run = substr(sha1("${google_compute_instance.database.instance_id} ${var.image_tag}"), 0, 12)
    }
    routes = {
      args = ["apply", "-f", "${local.files_dir}/routes.yaml"]
      # Only for a new database, so that changes made in the console stay.
      run = substr(sha1(google_compute_instance.database.instance_id), 0, 12)
    }
  }
}

resource "google_cloud_run_v2_job" "migrate" {
  name                = "gw-migrate"
  location            = var.region
  deletion_protection = false
  run_execution_token = local.jobs.migrate.run
  template {
    template {
      service_account = local.accounts.migrations
      max_retries     = 5
      timeout         = "300s"
      containers {
        image = local.images.gatewayctl
        args  = local.jobs.migrate.args
        resources {
          limits = { cpu = "1", memory = "512Mi" }
        }
        env {
          name  = "SECRETS_FILE"
          value = "/secrets/config.json"
        }
        volume_mounts {
          name       = "secrets"
          mount_path = "/secrets"
        }
      }
      volumes {
        name = "secrets"
        secret {
          secret = "gw-migrations"
          items {
            path    = "config.json"
            version = google_secret_manager_secret_version.migrations.version
          }
        }
      }
      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = google_compute_network.main.id
          subnetwork = google_compute_subnetwork.main.id
        }
      }
    }
  }
  depends_on = [terraform_data.database_boot, google_compute_firewall.database]
}

resource "google_cloud_run_v2_job" "routes" {
  name                = "gw-routes"
  location            = var.region
  deletion_protection = false
  run_execution_token = local.jobs.routes.run
  template {
    template {
      service_account = local.accounts.migrations
      max_retries     = 5
      timeout         = "300s"
      containers {
        image = local.images.gatewayctl
        args  = local.jobs.routes.args
        resources {
          limits = { cpu = "1", memory = "512Mi" }
        }
        env {
          name  = "SECRETS_FILE"
          value = "/secrets/config.json"
        }
        volume_mounts {
          name       = "secrets"
          mount_path = "/secrets"
        }
      }
      volumes {
        name = "secrets"
        secret {
          secret = "gw-migrations"
          items {
            path    = "config.json"
            version = google_secret_manager_secret_version.migrations.version
          }
        }
      }
      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = google_compute_network.main.id
          subnetwork = google_compute_subnetwork.main.id
        }
      }
    }
  }
  depends_on = [google_cloud_run_v2_job.migrate]
}

resource "google_cloud_run_v2_service" "gateway" {
  name                = "gateway"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account = local.accounts.gateway
    timeout         = "300s"
    scaling {
      min_instance_count = 0
      max_instance_count = 2 # also limits the cost and the database connections
    }
    containers {
      image = local.images.gateway
      ports {
        container_port = 8080
      }
      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = false # instance-based billing: it works between requests
      }
      env {
        name  = "CLOUD_RUN"
        value = "true"
      }
      env {
        name  = "SECRETS_FILE"
        value = "/secrets/config.json"
      }
      # The only private address tenant URLs may reach: the sample backend.
      env {
        name  = "GATEWAY_ALLOW_PRIVATE"
        value = "${local.vm_ip}/32:9444"
      }
      volume_mounts {
        name       = "secrets"
        mount_path = "/secrets"
      }
      startup_probe {
        period_seconds    = 3
        failure_threshold = 40 # the program waits up to a minute for the network
        tcp_socket {
          port = 8080
        }
      }
    }
    volumes {
      name = "secrets"
      secret {
        secret = "gw-gateway"
        items {
          path    = "config.json"
          version = google_secret_manager_secret_version.gateway.version
        }
      }
    }
    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.main.id
        subnetwork = google_compute_subnetwork.main.id
      }
    }
  }

  # A tag gives each tenant its own host: TENANT---gateway-NUMBER.REGION.run.app.
  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }
  dynamic "traffic" {
    for_each = var.tenants
    content {
      type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
      percent = 0
      tag     = traffic.value
    }
  }

  depends_on = [google_cloud_run_v2_job.routes]
}

resource "google_cloud_run_v2_service" "console" {
  name                = "console"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account = local.accounts.console
    timeout         = "60s"
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }
    containers {
      image = local.images.console
      ports {
        container_port = 8080
      }
      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = true # billed only while it answers
      }
      env {
        name  = "CLOUD_RUN"
        value = "true"
      }
      env {
        name  = "SECRETS_FILE"
        value = "/secrets/config.json"
      }
      env {
        name  = "CONSOLE_LISTEN"
        value = "0.0.0.0:8080"
      }
      env {
        name  = "CONSOLE_URL"
        value = local.console_url
      }
      env {
        name  = "OIDC_ISSUER"
        value = "https://accounts.google.com"
      }
      volume_mounts {
        name       = "secrets"
        mount_path = "/secrets"
      }
      startup_probe {
        period_seconds    = 3
        failure_threshold = 40 # the program waits up to a minute for the network
        tcp_socket {
          port = 8080
        }
      }
    }
    volumes {
      name = "secrets"
      secret {
        secret = "gw-console"
        items {
          path    = "config.json"
          version = google_secret_manager_secret_version.console.version
        }
      }
    }
    vpc_access {
      egress = "PRIVATE_RANGES_ONLY" # Google sign-in goes straight to the internet
      network_interfaces {
        network    = google_compute_network.main.id
        subnetwork = google_compute_subnetwork.main.id
      }
    }
  }

  depends_on = [google_cloud_run_v2_job.migrate]
}

# Anyone may call these two. That is meant: the gateway checks API keys and
# tokens itself, and the console has its own sign-in. Nothing else is public.
resource "google_cloud_run_v2_service_iam_member" "public" {
  for_each = {
    gateway = google_cloud_run_v2_service.gateway.name
    console = google_cloud_run_v2_service.console.name
  }
  name     = each.value
  location = var.region
  role     = "roles/run.invoker"
  member   = "allUsers"
}

resource "google_cloud_run_v2_worker_pool" "webhooks" {
  name                = "webhookworker"
  location            = var.region
  deletion_protection = false

  scaling {
    manual_instance_count = 1
  }
  template {
    service_account = local.accounts.worker
    containers {
      image = local.images.webhookworker
      resources {
        limits = { cpu = "1", memory = "512Mi" }
      }
      env {
        name  = "SECRETS_FILE"
        value = "/secrets/config.json"
      }
      volume_mounts {
        name       = "secrets"
        mount_path = "/secrets"
      }
    }
    volumes {
      name = "secrets"
      secret {
        secret = "gw-worker"
        items {
          path    = "config.json"
          version = google_secret_manager_secret_version.worker.version
        }
      }
    }
    vpc_access {
      egress = "PRIVATE_RANGES_ONLY" # webhooks leave through Cloud Run itself
      network_interfaces {
        network    = google_compute_network.main.id
        subnetwork = google_compute_subnetwork.main.id
      }
    }
  }

  depends_on = [google_cloud_run_v2_job.migrate]
}
