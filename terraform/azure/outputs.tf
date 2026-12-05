# Nothing sensitive is output: there is no key, secret or connection string to output.

output "oidc_issuer_url" {
  description = "Public issuer URL. Use it verbatim for kube-apiserver --service-account-issuer and the discovery document's issuer."
  value       = local.oidc_issuer
}

output "oidc_account_name" {
  description = "Storage account whose $web container must receive .well-known/openid-configuration and openid/v1/jwks."
  value       = azurerm_storage_account.oidc.name
}

output "pod_identity_client_id" {
  description = "Client id of the user-assigned managed identity (the azure.workload.identity/client-id value for the pod). An identifier, not a secret."
  value       = azurerm_user_assigned_identity.pod.client_id
}

output "data_account_name" {
  description = "Storage account holding the `allowed` and `denied` containers."
  value       = azurerm_storage_account.data.name
}

output "log_analytics_workspace_id" {
  description = "Workspace that receives the blob logs of the data account."
  value       = azurerm_log_analytics_workspace.audit.id
}
