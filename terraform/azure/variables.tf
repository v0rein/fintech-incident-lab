# NOT PROVEN: written and statically checked only. Nothing here has ever been applied.

variable "subscription_id" {
  description = "Azure subscription id. No default on purpose: the real id must never be committed."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", var.subscription_id))
    error_message = "subscription_id must be a GUID."
  }
}

variable "tenant_id" {
  description = "Entra tenant id. No default on purpose: the real id must never be committed."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", var.tenant_id))
    error_message = "tenant_id must be a GUID."
  }
}

variable "location" {
  description = "Azure region. The default is a guess: an Azure for Students subscription may restrict allowed regions (unproven)."
  type        = string
  default     = "southeastasia"
}

variable "name_prefix" {
  description = "Prefix for resource and storage account names. Lowercase letters and digits only, 3-16 chars (storage account names allow 24 and get a 4-char suffix)."
  type        = string
  default     = "fil"

  validation {
    condition     = can(regex("^[a-z0-9]{3,16}$", var.name_prefix))
    error_message = "name_prefix must be 3-16 lowercase letters or digits."
  }
}

variable "k8s_namespace" {
  description = "Kubernetes namespace of the service account that is allowed to exchange its token."
  type        = string
  default     = "lab"
}

variable "k8s_service_account" {
  description = "Kubernetes service account allowed to exchange its token."
  type        = string
  default     = "api"
}

variable "data_account_allowed_ips" {
  description = "Public IPv4 addresses (single IPs, not /31 or /32 ranges) allowed to reach the DATA storage account. The reader is a pod in a kind cluster on the operator's network, so the address is only known at run time. No default: the data account is deny-by-default and an IP must never be committed."
  type        = list(string)

  validation {
    condition     = length(var.data_account_allowed_ips) > 0 && alltrue([for ip in var.data_account_allowed_ips : can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}$", ip))])
    error_message = "data_account_allowed_ips needs at least one plain IPv4 address."
  }
}

variable "budget_amount" {
  description = "Subscription budget in USD per month. The author's credit is 100 USD in total and expires 2027-04-20."
  type        = number
  default     = 100
}

variable "budget_start_date" {
  description = "Budget start, must be the first day of a month, RFC 3339."
  type        = string
  default     = "2026-12-01T00:00:00Z"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-01T00:00:00Z$", var.budget_start_date))
    error_message = "budget_start_date must be the first of a month at 00:00:00Z, e.g. 2026-12-01T00:00:00Z."
  }
}

variable "budget_end_date" {
  description = "Budget end, RFC 3339. Default is the date the author's credit expires."
  type        = string
  default     = "2027-04-20T00:00:00Z"
}
