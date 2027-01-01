# No password or private key is ever in the state or in a plan file.
#
# 1. Ephemeral resources make random values. Terraform never stores them, and
#    they are different on every run.
# 2. The database secret is written first, with a write-only argument. That
#    happens only when the version is new, so later random values are ignored.
# 3. Everything else reads the stored secret back (ephemeral again) and is built
#    from it. So the VM, the programs, and the certificates always agree, even if
#    an earlier apply stopped halfway.

ephemeral "random_password" "database" {
  for_each = toset(["owner", "admin", "app", "worker", "console", "redis"])
  length   = 32
  special  = false # so that it needs no escaping in a URL or in SQL
}

ephemeral "tls_private_key" "new" {
  for_each    = toset(["ca", "server", "client"])
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

ephemeral "random_bytes" "sealing_key" {
  length = 32
}

resource "google_secret_manager_secret_version" "database" {
  secret = local.secrets.database
  # One line for each file: its name, a space, and its content in base64. The
  # VM's startup script and Terraform can both read that without extra tools.
  secret_data_wo = join("\n", [for name, content in {
    "roles"          = join("", [for r in ["owner", "admin", "app", "worker", "console"] : "${r}=${ephemeral.random_password.database[r].result}\n"])
    "redis.conf"     = "requirepass ${ephemeral.random_password.database["redis"].result}\n"
    "ca-key.pem"     = ephemeral.tls_private_key.new["ca"].private_key_pem
    "server-key.pem" = ephemeral.tls_private_key.new["server"].private_key_pem
    "client-key.pem" = ephemeral.tls_private_key.new["client"].private_key_pem
  } : "${name} ${base64encode(content)}"])
  secret_data_wo_version = var.secrets_version
}

ephemeral "google_secret_manager_secret_version" "database" {
  secret  = local.secrets.database
  version = google_secret_manager_secret_version.database.version
}

locals {
  stored = { for line in split("\n", ephemeral.google_secret_manager_secret_version.database.secret_data) :
    split(" ", line)[0] => base64decode(split(" ", line)[1]) if line != ""
  }
  password       = { for line in split("\n", trimspace(local.stored["roles"])) : split("=", line)[0] => split("=", line)[1] }
  redis_password = trimprefix(trimspace(local.stored["redis.conf"]), "requirepass ")

  # Where a program finds the files of its secret, and the database URLs.
  files_dir = "/tmp/secrets"
  database_url = { for r in ["owner", "admin", "app", "worker", "console"] :
    r => "postgres://gateway_${r}:${local.password[r]}@${local.vm_ip}:5432/gateway?sslmode=verify-full&sslrootcert=${local.files_dir}/ca.pem"
  }
  ca_file = { "ca.pem" = tls_self_signed_cert.ca.cert_pem }
}

resource "google_secret_manager_secret_version" "gateway" {
  secret = local.secrets.gateway
  secret_data_wo = jsonencode({
    env = {
      DATABASE_URL        = local.database_url["app"]
      REDIS_ADDR          = "${local.vm_ip}:6379"
      REDIS_PASSWORD      = local.redis_password
      WEBHOOK_SEALING_KEY = ephemeral.random_bytes.sealing_key.base64
      BACKEND_TLS_FILE    = "${local.files_dir}/backend-tls.yaml"
    }
    files = merge(local.ca_file, {
      "client.pem"     = tls_locally_signed_cert.client.cert_pem
      "client-key.pem" = local.stored["client-key.pem"]
      "backend-tls.yaml" = yamlencode({ backends = [for t in var.tenants : {
        tenant    = t
        backend   = local.backend_url
        ca_file   = "${local.files_dir}/ca.pem"
        cert_file = "${local.files_dir}/client.pem"
        key_file  = "${local.files_dir}/client-key.pem"
      }] })
    })
  })
  secret_data_wo_version = var.secrets_version
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.database]
  }
}

# The worker must open what the gateway sealed, so it gets the stored key.
ephemeral "google_secret_manager_secret_version" "gateway" {
  secret  = local.secrets.gateway
  version = google_secret_manager_secret_version.gateway.version
}

resource "google_secret_manager_secret_version" "worker" {
  secret = local.secrets.worker
  secret_data_wo = jsonencode({
    env = {
      WORKER_DATABASE_URL = local.database_url["worker"]
      WEBHOOK_SEALING_KEY = jsondecode(ephemeral.google_secret_manager_secret_version.gateway.secret_data).env.WEBHOOK_SEALING_KEY
    }
    files = local.ca_file
  })
  secret_data_wo_version = var.secrets_version
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.gateway]
  }
}

resource "google_secret_manager_secret_version" "console" {
  secret = local.secrets.console
  secret_data_wo = jsonencode({
    env = {
      CONSOLE_DATABASE_URL = local.database_url["console"]
      OIDC_CLIENT_ID       = var.oidc_client_id
      OIDC_CLIENT_SECRET   = var.oidc_client_secret
    }
    files = local.ca_file
  })
  secret_data_wo_version = var.secrets_version
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.database]
  }
}

resource "google_secret_manager_secret_version" "migrations" {
  secret = local.secrets.migrations
  secret_data_wo = jsonencode({
    env = {
      OWNER_DATABASE_URL = local.database_url["owner"]
      ADMIN_DATABASE_URL = local.database_url["admin"]
    }
    files = merge(local.ca_file, {
      "routes.yaml" = templatefile("${path.module}/routes.yaml.tftpl", { hosts = local.tenant_hosts, backend = local.backend_url })
    })
  })
  secret_data_wo_version = var.secrets_version
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.database]
  }
}
