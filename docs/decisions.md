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
- The `monitoring` ingress allow was first the whole namespace; Task 11 narrowed it (see below).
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

## Task 11: metrics, SLO, monitoring

- **Scrape allow is scoped.** `deploy/networkpolicy.yaml` allows API ingress on 8080 from namespace `monitoring` AND pod labels `app.kubernetes.io/{name=prometheus,component=server,instance=prometheus}` in one `from` entry (an AND; two entries would be an OR). Verified: Prometheus target UP, an arbitrary pod in `monitoring` times out. The labels come from the chart; renaming the Helm release (`prometheus`) or bumping the chart can change them, and the symptom is a DOWN `api` target, which `make monitoring` fails on. Any pod that can carry those labels in `monitoring` is trusted (labels are not an identity); `monitoring` has no admission policy. Accepted for the lab. `lab-client` and Prometheus can read `/metrics`, which holds route patterns, status codes and latencies only.
- **Hand-rolled exporter, no client library.** Three series; adding `prometheus/client_golang` would add a dependency tree for what is ~150 lines. Revisit if the series count grows.
- **SLO choices.** Availability = 1 - 5xx/all over user-facing routes (probes, `/metrics` and `unmatched` excluded). The 0.5% budget and the 500 ms p99 are the plan's starting values, not a customer commitment. A single threshold on a 5 min window, no multi-window multi-burn-rate: simple, and fast enough for a demo; it also pages on a 5 min blip. Upgrade path: the multiwindow pattern from the Google SRE workbook.
- **Failure modes the SLI can and cannot see** (review of the first version; each has an alert and a promtool test):
  - *Slow, no 5xx* (the Task 12 CPU burn): the 5xx ratio stays 1.0. `ApiLatencyBudgetBurn` (p99 > 500 ms, `for: 2m`). No traffic gives no p99 (an `and on()` guard removes the NaN) and cannot fire it.
  - *Pod NotReady:* the Service drops it, user traffic stops, the 5xx ratio is EMPTY, and the first version's alert resolved during the outage (its first proof only worked because 5xx appeared before NotReady). `ApiDown` does not use user traffic: `absent(up{job="api"} == 1)` or a majority of kubelet `/readyz` probes failing over 1 min. Prometheus scrapes the pod IP directly, so it keeps scraping a NotReady pod; the probe counters are what show it.
  - *Clients that time out:* classified `context.Canceled`, so out of the SLI by design. `ApiRequestsCanceledHigh` (> 20% for 2 min) makes a timeout-only failure visible. Canceled is not folded into 5xx. A weakness: a client that never sets a deadline and keeps waiting is neither counted nor cancels.
  - *Idle versus unreachable:* any traffic-derived SLI cannot tell them apart. `ApiNoTraffic` is a warning (5 min idle for 5 min) and fires whenever nothing generates load; the incident run keeps `scripts/load.sh` running (Task 12 creates it). Known limitation.
  - *Scanner flood:* `route="unmatched"` is excluded from the denominator, otherwise a flood of 404s would dilute real 5xx below the threshold.
  - *First error of a fresh pod* is invisible to `rate()` if its series is created at 1, so the known route x code series start at 0. A route not in the table (a future handler) must be added through `route(...)` in `handler.go`, which does it. A handler panic is recorded as 500 and re-raised (`http.ErrAbortHandler` is neither).
  - *Unresponsive pod (probe timeouts), known gap.* `ApiDown`'s probe branch counts `/readyz` responses the API itself recorded. A kubelet probe that hits its 3 s `timeoutSeconds` is a client hang-up, so it lands in `http_requests_canceled_total`, which is excluded from the numerator and the denominator, and `slo:canceled:ratio_rate5m` excludes `/readyz` too. A CPU-starved pod that cannot answer at all can therefore show in neither the probe ratio nor the canceled alert. `up == 0` (scrape timeout 10 s) and `ApiLatencyBudgetBurn` cover it only partly. Task 12's CPU burn may land exactly here; if the run shows it, count `/readyz` cancels as probe failures. Not fixed on purpose: one live run should show whether it matters before the rules grow.
  - *One outage, several notifications.* Alertmanager has one route with `group_by: [alertname]` and no inhibition, so one outage can notify for `ApiErrorBudgetBurn`, `ApiDown` and later `ApiNoTraffic` (the live run had two active at once). Harmless with the log-only receiver; with Telegram it would be two or three messages per incident. Left as is until there is a real receiver to tune against; the page/warning severities are already split.
  - *What Task 12's `load.sh` must do for `ApiLatencyBudgetBurn` to be provable:* steady `POST /transfers` through the Service at a few requests per second (the alert filters on that route; other routes or no traffic give an empty p99 and silence), with a client timeout LONGER than the slowed latency (anything slower than the timeout becomes `canceled`, never enters the histogram, and only `ApiRequestsCanceledHigh` sees it). Whether the CPU burn slows the pod inside its 250m limit is unproven.
- **Canceled requests.** The middleware checks `r.Context().Err()` after the handler returns; a canceled client moves the request to `http_requests_canceled_total`. Side effect: a request cancelled just as the server finished successfully is also not counted as a success. Negligible.
- **Retention is 2 days, emptyDir.** `slo:error_budget_remaining:ratio` therefore covers "since the series began" (capped at 2 days), not 30 days, and is lost when the Prometheus pod restarts. Pod restart also loses ALERTS history; Task 12 should read state live, not later.
- **Install.** `make monitoring` = `scripts/monitoring.sh`: namespace, Secret `grafana-admin` and ConfigMap `grafana-dashboards` (from `monitoring/dashboard.json`) applied first, the rules (`monitoring/rules.yaml`, the same file `make test-slo` tests) injected into the Prometheus chart through a temp values file, then both charts. The Prometheus server image is `PROMETHEUS_IMAGE` from `tools.env`, so promtool and the server are the same binary. The chart prints "this chart is deprecated" (upstream); pinned anyway.
- **Secrets.** Grafana password is generated into `.env` and the Secret; never printed; `.env` without a trailing newline no longer gets the new key glued onto its last line (selftested). The optional Telegram token goes into Secret `alertmanager-telegram` (from a mode-600 temp file) and Alertmanager reads it with `bot_token_file`: it is NOT in the helm values, the helm release Secret, or the ConfigMap. The first version put it in the chart's Alertmanager config, which lives in ConfigMap `prometheus-alertmanager` and is readable cluster-wide by the Prometheus ClusterRole (`configmaps` get/list/watch): a wider exposure than Falco's token (release Secret). Remaining exposure: anyone who can read Secrets in `monitoring`. A changed token needs an Alertmanager pod restart (subPath mounts do not refresh); `make monitoring` does it. Verified only with a fake value (`helm template`, `amtool check-config`); never exercised with Telegram.
- **`--web.enable-lifecycle` stays on.** The chart's config-reloader sidecar POSTs to `/-/reload`, which needs it. Known exposure: any pod that can reach `prometheus-server:80` can reload or (with `/-/quit`) stop Prometheus. `monitoring` has no default-deny NetworkPolicy and Kyverno does not cover it. Accepted for the lab; the admin API (series deletion) stays off.
- **Failure injection for the live proof.** `ALTER DATABASE lab ALLOW_CONNECTIONS false` plus `pg_terminate_backend` on the lab sessions, restored with `ALLOW_CONNECTIONS true`. Postgres is never restarted (emptyDir data; see Task 12 notes). With it off, new connections fail, so `/readyz` and transfers return 5xx and the pod goes NotReady; the API pod itself is not restarted.
