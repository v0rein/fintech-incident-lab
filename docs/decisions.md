# Decisions

## Task 7: admission policies

Both policies match only `namespace=lab` (`namespaceSelector` on `kubernetes.io/metadata.name`) and `CREATE`/`UPDATE` of `pods` and `pods/ephemeralcontainers`. Kyverno autogenerates the Deployment/StatefulSet/DaemonSet/Job/CronJob rules, so workloads are covered too (verified: bad Deployments are denied at create time). Falco (privileged, host mounts) and `monitoring` are never touched. `failurePolicy: Fail` on both.

### Kinds and offline testing
- Signature: `ImageValidatingPolicy`. Hardening: `ValidatingPolicy` (both `policies.kyverno.io/v1`, not the deprecated `ClusterPolicy`).
- Pinned `kyverno` CLI v1.20.0 runs `ValidatingPolicy` offline with `kyverno test` (each result needs `isValidatingPolicy: true`). It cannot test signature verification (needs a registry), but `kyverno apply policies/verify-signature.yaml --resource ...` parses the YAML and compiles the CEL offline (a CEL syntax error exits 1). Malformed YAML with a non-mapping spec is skipped with exit 0, so the CI step is a CEL check, not a schema check.
- `make test-policies` = `kyverno test` (37 results) + `scripts/check-reasons.sh` (each `bad-*` fixture must fail with exactly the one message in `policies/tests/reasons.txt`, no other) + the offline parse of the signature policy.

### What `verify-signature` enforces (deny by default)
Every image of every pod in `lab` (containers, initContainers, ephemeralContainers) must be either:
- under `kind-registry:5000/` AND signed by the lab key (`labkey`), or
- on the allowlist: today only the postgres digest used by `deploy/postgres.yaml` (`...@sha256:f2f98726...`).

Anything else (docker.io, another registry, a tag-only postgres, or the `localhost:5001/` host-alias of the lab registry) is denied with "image is not allowed in lab". Adding an image means editing the policy; there is no wildcard. `validationConfigurations.required: false` is needed because the allowlisted postgres image matches `*` but is never signed; the allowlist expression is what denies everything else. The `localhost:5001` alias is deliberately NOT in the allowed set: Kyverno runs in the cluster and cannot dial the host's `localhost:5001`, so allowing it would make the decision depend on a connection error (fail-closed via `failurePolicy: Fail`) instead of a policy rule. Denying it in the allowlist gives a clear reason and does not rely on the network. The lab only ever deploys by the `kind-registry:5000` name.

Out of scope: the signature proves "someone holding the lab key signed this digest", nothing about what is inside it (see the offline trade-offs in `docs/spikes/03-kyverno-signature.md`). The postgres digest is trusted by pin, not by signature.

### What `pod-hardening` enforces
For containers, initContainers and ephemeralContainers (`kubectl debug` is matched through `pods/ephemeralcontainers`; verified denied for a `sysadmin` profile and for a docker.io image):
- not `privileged`; `allowPrivilegeEscalation` explicitly `false` (unset is denied);
- no `capabilities.add`; `capabilities.drop` contains `ALL`;
- `readOnlyRootFilesystem: true`;
- non-root: `runAsNonRoot` true and `runAsUser` not 0 (container value overrides pod value; unset is denied);
- seccomp `RuntimeDefault` or `Localhost` (unset or `Unconfined` is denied);
- cpu AND memory limits present and greater than zero (`"0"`, `0m`, `0Mi` are denied; parsed as quantities);
- `hostPID`, `hostIPC`, `hostNetwork` false or unset; no `hostPath` volume; no `hostPort`; volumes limited to an allowlist (`emptyDir`, `configMap`, `secret`, `projected`, `downwardAPI`, `persistentVolumeClaim`, `ephemeral`) so `nfs`, `csi`, `gitRepo` and the like are denied.

Explicitly NOT enforced: sysctls, SELinux/AppArmor options, `procMount`, service-account choice, image pull policy, resource *requests*, ephemeral-storage limits, network egress (that is NetworkPolicy, Task 10). This is a baseline for the lab's threat story ("attacker launches their own pod"), not a full Pod Security Standard.

Proof 2 of the review (SYS_ADMIN, hostPID, hostNetwork, hostPath `/`, zero limits, allowPrivilegeEscalation) and proof 1 (docker.io image) are all denied now; `make demo-admission` asserts the deny reason of each.

### Postgres
It is the only allowlisted image. The hardening policy still applies to it and it passes (non-root uid 70, read-only rootfs, drop ALL, seccomp, limits, emptyDir mounts only).

### Deploy by digest
`make up` builds, pushes, signs the pushed digest if `cosign verify` does not already pass, then applies `deploy/api.yaml` through `sed` with the digest substituted (`image: kind-registry:5000/api@sha256:...`), and fails if the rendered manifest has no `@sha256:`. The committed manifest keeps the tag. Builds use `--provenance=false --sbom=false`: the default attestation embeds a timestamp, so every rebuild had a new digest and `make up` re-signed and rolled the Deployment each time.

### Task 10 test client
The in-cluster client that tests NetworkPolicy ingress must NOT run in `lab`: an unsigned image as root would be denied twice. It runs in a separate namespace `lab-client`, outside both policies. That is also the more realistic test (it crosses a namespace boundary), and the NetworkPolicy must then allow ingress to the API from that namespace (or the test proves it is blocked). Do not weaken the policies or add exceptions for it.

### Task 10: deliberate test affordances in the NetworkPolicy
- `deploy/networkpolicy.yaml` allows the whole `lab-client` namespace to reach the API on 8080, `/diag` included, and a permanent `client` pod (unsigned busybox, outside both Kyverno policies by design, see above) runs there. That is the test harness for ingress; it is also a standing path to the vulnerable endpoint inside the cluster. Accepted for the lab, not a production pattern. `lab-client` stays: Task 11 reuses it.
- It also allows the whole `monitoring` namespace to the API on 8080 for Prometheus scraping. Task 11 narrows this with a `podSelector` on the Prometheus pod once the chart's labels are known.
- `make up` applies the policy last, after the app is Ready (`make netpol`); `make attack` removes and re-applies it during stage 3 for the before/after contrast, and restores it on exit (a SIGKILL cannot be trapped: run `make netpol`).

### Falco detector limits and known gaps
Rules: `falco/rules.yaml`. What they do not cover, on purpose or because it cannot be done here:
- **Telegram token in the cluster.** When configured, it lands in the falcosidekick release Secret and is readable with `helm get values falco -n falco` by anyone with cluster-admin. Unavoidable with this chart; acknowledged. It never goes into a tracked file or onto a command line (`make falco` writes a mode-600 temp file).
- **DNS exfiltration is not detected.** Egress to port 53 on the service CIDR is allow-listed (the API needs DNS), so data smuggled out in a benign-shaped hostname passes the outbound rule. Same for the `/diag` v2 name resolution noted in the README.
- **Tunnelling through the Postgres Service is not detected.** Its destination and port are the legitimate ones.
- **Any `Lab API*` alert at or after the start counts as detection.** An unrelated `kubectl exec` into the api container during a run would be counted as the attack being detected; `timeline.py` cannot tell them apart. Keep the cluster quiet during a measured run.
- **Output is one alert per spawned process**, not per attack. MTTD must take the FIRST lab-rule alert at or after the stage-1 start.
- **Warm-up after a Falco restart: 5 to 40 s** before the first alert on an already-running pod (measured in Task 9). Task 12 must wait it out (a canary exec, or wait for the first alert) or a run records "not detected".
- **The benign `/diag` exemption is capped at 253 host characters.** Falco truncates `proc.cmdline` at about 4096 bytes, so an unbounded pattern let a padded payload lose its tail and still match the exemption (found in review, fixed). Any exemption regex over `proc.cmdline` must be length-bounded.
