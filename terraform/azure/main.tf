# Stage 4 of the lab, Azure side. WRITTEN AND STATICALLY CHECKED ONLY, NEVER APPLIED. NOT PROVEN. See README.md.
#
# Intended story (unproven): a pod in kind holds a projected service-account token. Entra accepts it through a
# federated credential on ONE user-assigned managed identity. That identity has Storage Blob Data Reader on ONE
# container. Reads of `allowed` are meant to succeed, reads of `denied` to fail with 403, and both are meant to
# show up in Log Analytics.

locals {
  tags = {
    project    = "fintech-incident-lab"
    managed-by = "terraform"
    proven     = "false"
  }

  # Must equal, byte for byte, the kube-apiserver --service-account-issuer and the "issuer" field of the
  # discovery document. No trailing slash on purpose. Unproven that Entra accepts this form.
  oidc_issuer = trimsuffix(azurerm_storage_account.oidc.primary_web_endpoint, "/")
}

resource "azurerm_resource_group" "this" {
  name     = "${var.name_prefix}-stage4-rg"
  location = var.location
  tags     = local.tags
}

# ---------- OIDC discovery: the one place that is public on purpose ----------

# Serves only the public discovery document and the public JWKS through the static website ($web).
# Holds no customer data and no private key. The signing key's PRIVATE half stays with the kube-apiserver.
resource "azurerm_storage_account" "oidc" {
  # checkov:skip=CKV_AZURE_59:The static website endpoint must be reachable from the internet: Entra fetches /.well-known/openid-configuration and the JWKS from here without credentials. Only public documents live in this account.
  # checkov:skip=CKV_AZURE_35:Same reason as CKV_AZURE_59: the default network action must stay Allow for Entra to reach the discovery document.
  # checkov:skip=CKV_AZURE_190:Anonymous read of the $web container is the point of a static website. The account has no other container.
  # checkov:skip=CKV2_AZURE_47:Same reason as CKV_AZURE_190: anonymous access is needed for the discovery document.
  # checkov:skip=CKV2_AZURE_1:No customer-managed key: the account holds two public JSON files, Microsoft-managed keys are enough.
  # checkov:skip=CKV2_AZURE_33:No private endpoint: the discovery endpoint is public by design and a private endpoint bills by the hour.
  # checkov:skip=CKV_AZURE_206:LRS on purpose: the cheapest valid SKU, the two files are re-creatable from the README steps.
  # checkov:skip=CKV2_AZURE_38:No soft delete on blobs: the files are re-uploaded by the README steps, and soft-deleted copies would still bill.
  # checkov:skip=CKV_AZURE_33:The queue service is not used; this account holds only the static website.
  name                = "${var.name_prefix}oidc"
  resource_group_name = azurerm_resource_group.this.name
  location            = azurerm_resource_group.this.location

  account_kind             = "StorageV2"
  account_tier             = "Standard"
  account_replication_type = "LRS"

  https_traffic_only_enabled      = true
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
  local_user_enabled              = false
  default_to_oauth_authentication = true
  allow_nested_items_to_be_public = true # needed for the static website; see the skips above
  public_network_access           = "Enabled"

  tags = local.tags
}

resource "azurerm_storage_account_static_website" "oidc" {
  storage_account_id = azurerm_storage_account.oidc.id
  index_document     = "index.html"
  error_404_document = "404.html"
}

# ---------- Customer data: private, Entra-only ----------

resource "azurerm_storage_account" "data" {
  # checkov:skip=CKV2_AZURE_1:No customer-managed key: lab data is synthetic, Microsoft-managed keys are enough. A Key Vault would add cost and surface.
  # checkov:skip=CKV2_AZURE_33:No private endpoint: it bills by the hour and the reader is a kind pod outside Azure. Network access is an IP allow list plus Entra and RBAC instead.
  # checkov:skip=CKV_AZURE_206:LRS on purpose: cheapest valid SKU, the data is synthetic and re-creatable.
  # checkov:skip=CKV2_AZURE_38:No blob soft delete: synthetic data, and retained copies would bill against a 100 USD credit.
  # checkov:skip=CKV_AZURE_33:The queue service is not used by this lab and no queue exists; blob logging, the one that matters here, is the diagnostic setting below.
  # checkov:skip=CKV_AZURE_59:public_network_access stays Enabled because the reader is a pod in a kind cluster outside Azure. The network_rules block below denies by default and admits only operator-supplied IPs; shared-key and anonymous access are off.
  name                = "${var.name_prefix}data"
  resource_group_name = azurerm_resource_group.this.name
  location            = azurerm_resource_group.this.location

  account_kind             = "StorageV2"
  account_tier             = "Standard"
  account_replication_type = "LRS"

  https_traffic_only_enabled      = true
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
  local_user_enabled              = false
  default_to_oauth_authentication = true
  allow_nested_items_to_be_public = false
  public_network_access           = "Enabled" # reachable only through the IP rules below

  network_rules {
    default_action = "Deny"
    ip_rules       = var.data_account_allowed_ips
    bypass         = ["AzureServices"]
  }

  tags = local.tags
}

# `allowed` is the only container the pod identity may read; `denied` is the control that must stay unreadable.
resource "azurerm_storage_container" "allowed" {
  # checkov:skip=CKV2_AZURE_21:Blob read logging is configured by azurerm_monitor_diagnostic_setting.data_blob on the account blob service (StorageRead, StorageWrite, StorageDelete); Checkov cannot follow the interpolated target id.
  name                  = "allowed"
  storage_account_id    = azurerm_storage_account.data.id
  container_access_type = "private"
}

resource "azurerm_storage_container" "denied" {
  # checkov:skip=CKV2_AZURE_21:Same as the allowed container: logging is on the blob service through azurerm_monitor_diagnostic_setting.data_blob.
  name                  = "denied"
  storage_account_id    = azurerm_storage_account.data.id
  container_access_type = "private"
}

# ---------- Identity: user-assigned managed identity + federation ----------

# A managed identity, not an app registration: creating one needs no Entra directory permissions, which
# university tenants often withhold.
resource "azurerm_user_assigned_identity" "pod" {
  name                = "${var.name_prefix}-pod-identity"
  resource_group_name = azurerm_resource_group.this.name
  location            = azurerm_resource_group.this.location
  tags                = local.tags
}

# Intended: only a token issued by the kind apiserver for this exact service account and this audience is
# exchanged. Unproven that kind can issue a token Entra accepts.
resource "azurerm_federated_identity_credential" "pod" {
  name                      = "kind-${var.k8s_namespace}-${var.k8s_service_account}"
  user_assigned_identity_id = azurerm_user_assigned_identity.pod.id
  issuer                    = local.oidc_issuer
  subject                   = "system:serviceaccount:${var.k8s_namespace}:${var.k8s_service_account}"
  audience                  = ["api://AzureADTokenExchange"]
}

# The ONLY role assignment in this configuration. Scope is the `allowed` CONTAINER, not the account and not
# the resource group. Intended: reads of `denied` are refused with 403. Unproven.
resource "azurerm_role_assignment" "pod_reads_allowed" {
  scope                = azurerm_storage_container.allowed.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.pod.principal_id
  principal_type       = "ServicePrincipal"
}

# ---------- Audit: the Azure counterpart of the AWS CloudTrail evidence ----------

resource "azurerm_log_analytics_workspace" "audit" {
  name                = "${var.name_prefix}-stage4-logs"
  resource_group_name = azurerm_resource_group.this.name
  location            = azurerm_resource_group.this.location
  sku                 = "PerGB2018"
  retention_in_days   = 30 # the provider's lower bound
  daily_quota_gb      = 1  # caps ingestion, so a runaway reader cannot burn the credit
  tags                = local.tags
}

# Blob read/write/delete on the data account, including refused requests, into StorageBlobLogs. Intended to
# show the allowed read and the denied one. Unproven.
resource "azurerm_monitor_diagnostic_setting" "data_blob" {
  name                       = "blob-to-law"
  target_resource_id         = "${azurerm_storage_account.data.id}/blobServices/default"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.audit.id

  enabled_log {
    category = "StorageRead"
  }
  enabled_log {
    category = "StorageWrite"
  }
  enabled_log {
    category = "StorageDelete"
  }
}

# ---------- Cost guard ----------

# Budget over the whole subscription (the credit is subscription-wide). Notifications go to the Owner role,
# so no email address is committed. Unproven that the Azure for Students offer accepts budgets at all; if it
# does not, apply fails here and this one resource must be dropped.
resource "azurerm_consumption_budget_subscription" "credit" {
  name            = "${var.name_prefix}-credit-guard"
  subscription_id = "/subscriptions/${var.subscription_id}"

  amount     = var.budget_amount
  time_grain = "Monthly"

  time_period {
    start_date = var.budget_start_date
    end_date   = var.budget_end_date
  }

  notification {
    enabled       = true
    threshold     = 50
    operator      = "GreaterThan"
    contact_roles = ["Owner"]
  }

  notification {
    enabled       = true
    threshold     = 90
    operator      = "GreaterThan"
    contact_roles = ["Owner"]
  }
}
