terraform {
  required_version = ">= 1.10"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.0" # exact version pinned by the committed .terraform.lock.hcl
    }
  }
}

# No credentials are needed for fmt/validate. They would only be read at plan/apply, which has NEVER been run.
# Authentication, if this is ever applied, is the Azure CLI or OIDC of the operator; no key is configured here.
provider "azurerm" {
  subscription_id = var.subscription_id
  tenant_id       = var.tenant_id

  # Data-plane calls (the static website setting) use Entra ID, not a storage key: both accounts have
  # shared_access_key_enabled = false.
  storage_use_azuread = true

  features {}
}
