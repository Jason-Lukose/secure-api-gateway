# The certificates for mutual TLS to the sample backend, and for TLS to Postgres.
# Certificates are public and may be in the state. The private keys go in through
# write-only arguments, read from the database secret (secrets.tf).
#
# They last 30 days, which is longer than any demo should.

resource "tls_self_signed_cert" "ca" {
  private_key_pem_wo         = local.stored["ca-key.pem"]
  private_key_pem_wo_version = var.secrets_version
  is_ca_certificate          = true
  max_path_length            = 0
  validity_period_hours      = 720
  allowed_uses               = ["cert_signing"]
  subject {
    common_name = "gateway demo authority"
  }
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.database]
  }
}

resource "tls_cert_request" "server" {
  private_key_pem_wo         = local.stored["server-key.pem"]
  private_key_pem_wo_version = var.secrets_version
  ip_addresses               = [local.vm_ip]
  subject {
    common_name = "gateway-database"
  }
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.database]
  }
}

resource "tls_cert_request" "client" {
  private_key_pem_wo         = local.stored["client-key.pem"]
  private_key_pem_wo_version = var.secrets_version
  subject {
    common_name = "gateway"
  }
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret_version.database]
  }
}

resource "tls_locally_signed_cert" "server" {
  cert_request_pem              = tls_cert_request.server.cert_request_pem
  ca_cert_pem                   = tls_self_signed_cert.ca.cert_pem
  ca_private_key_pem_wo         = local.stored["ca-key.pem"]
  ca_private_key_pem_wo_version = var.secrets_version
  validity_period_hours         = 720
  allowed_uses                  = ["digital_signature", "server_auth"]
}

resource "tls_locally_signed_cert" "client" {
  cert_request_pem              = tls_cert_request.client.cert_request_pem
  ca_cert_pem                   = tls_self_signed_cert.ca.cert_pem
  ca_private_key_pem_wo         = local.stored["ca-key.pem"]
  ca_private_key_pem_wo_version = var.secrets_version
  validity_period_hours         = 720
  allowed_uses                  = ["digital_signature", "client_auth"]
}
