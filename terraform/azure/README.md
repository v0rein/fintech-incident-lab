# Azure half of stage 4 (Terraform)

> **NOT APPLIED. NOT PROVEN.** This was written and statically checked only (`fmt`, `validate`, Checkov). It has never been
> planned or applied against any Azure subscription, because the author could not apply cloud infrastructure from the
> account that was available (see "Why it was never applied"). Nothing in this directory is evidence that stage 4 works on Azure.

## What a reviewer can and cannot conclude

Can conclude:

- The files are syntactically valid Terraform for `azurerm` 5.x (`terraform validate` passes) and formatted (`terraform fmt -check`).
- A static scanner (Checkov) found no unsuppressed issue. Every suppression is inline in `main.tf` with its reason.
- The *intended* design: what is public on purpose, what is private, and which single scope the one role assignment has.
- No key, secret, connection string, tenant id or subscription id is in the repository. Both ids are variables without a default.

Cannot conclude (all of this is UNPROVEN):

1. That a kind cluster can issue a service-account token that Entra ID accepts for the federated credential
   (issuer form, discovery document, JWKS, audience `api://AzureADTokenExchange`, subject `system:serviceaccount:lab:api`).
2. That the role assignment at container scope really blocks the `denied` container (expected: HTTP 403 on read).
3. That the diagnostic setting produces `StorageBlobLogs` rows that show both the allowed read and the refused one.
4. That the Azure for Students offer accepts every resource here (a region restriction, the budget resource, the diagnostic setting).
5. That the apply order works. A role assignment to a fresh managed identity can fail on replication lag; there is no retry logic.
6. Any claim about cost. The SKUs are the cheapest valid ones, but nothing was ever billed or measured.

## Why it was never applied

The account available to the author is managed by a third party and does not allow the command-line tooling that applying
this needs. Only the browser console was usable, which cannot run Terraform. No attempt was made to get around those
restrictions: they are someone else's access controls, and bypassing them would undercut a security portfolio.
Remaining ways to prove it: an Azure account the author controls, or another machine or identity that the restrictions admit.

How this relates to the rest of the repo: stage 4 of the lab (an attacker uses cloud credentials found in the pod) was first
designed against AWS, and the AWS counterpart in `secure-batch-pipeline/terraform` is in the same state (written, checked
statically, never applied). The AWS account never became usable, so the same idea was re-expressed here for Azure. Neither
version has been applied, and the main README lists stage 4 as not proven.

## Intended story

An attacker finds cloud credentials in the compromised pod. The credentials are short-lived and scoped to ONE storage container:
the pod's projected service-account token is exchanged at Entra for a token of one user-assigned managed identity, which can read
`allowed` and nothing else. A read of `denied` is refused and logged. No static key exists anywhere.

## Resources and scopes

| Resource | Role | Notes |
|---|---|---|
| `azurerm_resource_group.this` | Holds everything | One `destroy` removes all of it |
| `azurerm_storage_account.oidc` | Serves the OIDC discovery documents | Static website (`$web`). Public read on purpose: Entra must fetch `.well-known/openid-configuration` and `openid/v1/jwks` without credentials. HTTPS only, TLS 1.2, shared key off, local users off. No customer data, no private key. |
| `azurerm_storage_account_static_website.oidc` | Enables `$web` | |
| `azurerm_storage_account.data` | Customer data | Private. `allow_nested_items_to_be_public = false`, shared key off, HTTPS only, TLS 1.2, network default `Deny` plus the IPs in `data_account_allowed_ips`. |
| `azurerm_storage_container.allowed` / `.denied` | The two containers | Both `private` |
| `azurerm_user_assigned_identity.pod` | The identity the pod becomes | A managed identity, not an app registration: no Entra directory permission is needed |
| `azurerm_federated_identity_credential.pod` | Trust of the kind issuer | issuer = static website endpoint of the OIDC account, subject `system:serviceaccount:lab:api`, audience `api://AzureADTokenExchange` |
| `azurerm_role_assignment.pod_reads_allowed` | The only role assignment | **`Storage Blob Data Reader`, scope = the `allowed` container.** Not the account, not the resource group. `denied` has no assignment. |
| `azurerm_log_analytics_workspace.audit` | Where the logs go | `PerGB2018`, retention 30 days (the provider's minimum), daily cap 1 GB |
| `azurerm_monitor_diagnostic_setting.data_blob` | Audit | `StorageRead`, `StorageWrite`, `StorageDelete` of the data account's blob service into the workspace (the Azure counterpart of the AWS CloudTrail evidence in the spec) |
| `azurerm_consumption_budget_subscription.credit` | Cost guard | Alerts at 50% and 90%, sent to the `Owner` role (no email in the repo) |

Every taggable resource carries `project=fintech-incident-lab`, `managed-by=terraform`, `proven=false`.

## Cost guards

The author's credit is 100 USD and expires on 2027-04-20; after that the subscription is disabled. Choices that follow from that:
`Standard_LRS` on both accounts (no GRS), no private endpoint or other hourly-billed resource, log ingestion capped at 1 GB/day, and the
budget above. Unproven: whether the Azure for Students offer type accepts consumption budgets at all. If apply fails on
`azurerm_consumption_budget_subscription.credit`, remove that one resource and set a budget alert in the portal instead. Do not
upgrade to pay-as-you-go to get around it: that loses the no-surprise-bill guarantee. Budgets alert, they do not stop spending.

## Local checks (no Azure credentials)

```bash
make tf-azure-check   # fmt -check, init -backend=false -lockfile=readonly, validate, Checkov, all in pinned Docker images
```

CI runs the same target as the job `terraform-azure (fmt, validate, checkov)`. `init -backend=false` only downloads the provider from
the public registry. The committed `.terraform.lock.hcl` pins the provider and carries checksums for linux, macOS and Windows.

## What it would take to prove it (manual steps, none done)

1. Have a working Azure login in a tenant that allows it. Create a variable file outside the repo with `subscription_id`, `tenant_id`
   and `data_account_allowed_ips` (the public IP of the machine running the pod). Never commit it (`*.tfvars` is git-ignored here).
2. Apply only the OIDC account first: `terraform apply -target=azurerm_storage_account_static_website.oidc` and read
   `terraform output oidc_issuer_url`.
3. Create the kind cluster with the apiserver flags `--service-account-issuer=<that URL>`, a `--service-account-signing-key-file` and
   `--service-account-key-file`, and `--api-audiences` including `api://AzureADTokenExchange`. The current `incident-lab` cluster has
   none of these, so it must be recreated.
4. Publish the discovery document (its `issuer` must equal the URL byte for byte) and the JWKS (public part of the signing key only)
   into `$web` at `.well-known/openid-configuration` and `openid/v1/jwks`. Check that both are fetchable anonymously over HTTPS.
5. `terraform apply` the rest. Upload a test blob to `allowed` and one to `denied` (needs a data-plane role for the operator; shared key is off).
6. Run a pod as service account `lab/api` with a projected token (audience `api://AzureADTokenExchange`), exchange it at Entra for a
   token of the managed identity (client id from `terraform output pod_identity_client_id`), and read the blob in `allowed`.
7. Read the blob in `denied`. Expected: 403. Record the actual result, whatever it is.
8. In Log Analytics, query `StorageBlobLogs` for both requests (status codes, caller identity). Expected: one success, one refusal.
9. `terraform destroy`. Check in the portal that the resource group is gone.

## Destroy

```bash
terraform destroy -var-file=<your private tfvars>
```

Nothing is protected from deletion. Soft delete is off, so the containers and logs go with the accounts and the workspace.
Remove the kind cluster separately (`make down`).

## Assumptions to re-check at the first real apply

- `storage_use_azuread = true` in the provider block, needed because shared key is off. Not every storage operation supports it.
- `public_network_access = "Enabled"` on the data account is only narrowed by IP rules. The pod's egress IP must be listed, and the
  `bypass = ["AzureServices"]` setting is there so the diagnostic pipeline is not blocked.
- Region `southeastasia` is a guess; a student subscription may allow only some regions.
- Federated credential propagation can take a few minutes; the first token exchange may fail and then succeed.
