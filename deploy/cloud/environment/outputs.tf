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
