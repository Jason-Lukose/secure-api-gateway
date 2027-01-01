output "console_url" {
  value = local.console_url
}

output "gateway_url" {
  value = local.gateway_url
}

output "tenant_hosts" {
  description = "The host names gatewayctl apply assigned to the tenants."
  value       = local.tenant_hosts
}

output "database_address" {
  description = "Private address of the VM."
  value       = local.vm_ip
}

# For smoke.sh, which plans again with the same values.
output "image_tag" {
  value = var.image_tag
}

output "secrets_version" {
  value = var.secrets_version
}
