# fintech-incident-lab

One incident, end to end, on a laptop: an attacker gets a shell in a small Go money-transfer API running on a kind cluster, and the lab measures what stops, detects and recovers from it. The controls under test are Kyverno admission, Falco runtime detection, NetworkPolicy and an availability SLO. Admission control, runtime detection, the NetworkPolicy stage, the SLO alerts and the scripted recovery are built and were run end to end (`make incident`, `evidence/r1/`); the cloud stages are not built yet. See [Proven / not proven](#proven--not-proven).

The app is a Go transfer API with Postgres (accounts, transfers). It ships with one deliberate, labelled weakness: `POST /diag` in the `v1` image runs a shell command built from user input (`internal/api/diag_unsafe.go`, compiled only with `-tags lab_unsafe`). The `v2` image is the fix: a safe resolver, no shell in the image. The lab attacks only its own app, on loopback; there is no exploit tooling beyond that.

## The incident, stage by stage

| # | Stage | Control | Status |
|---|---|---|---|
| 1 | Attacker gets a shell in the API pod via `/diag` | Falco rules: shell spawned, sensitive file read, unexpected outbound | **Proven locally**, `make falco` + `make events`: a shell injected through `/diag` with no TTY is alerted in about 0.1 to 0.2 s (Falcosidekick log), and 5,600+ ordinary requests per run raise zero lab-rule alerts. Telegram delivery is wired but not exercised. `make attack` runs it end to end after a Falco warm-up canary and `scripts/timeline.py report` prints MTTD (first lab-rule alert at or after the stage-1 start). That MTTD is a sensor-latency floor, not attacker dwell time or time-to-human: it spans "injection request sent" to the kernel event time of the injected shell, on one VM clock, one run, with Telegram delivery and the warm-up canary excluded. Limits: `docs/decisions.md` |
| 2 | Attacker launches their own pod: unsigned image, privileged, root, host mounts | Kyverno admission (`policies/`) | **Proven**, `make demo-admission` |
| 3 | Attacker reaches other services or sends data out | NetworkPolicy default-deny with explicit allows (`deploy/networkpolicy.yaml`) | **Proven locally**, `make attack RUN=<id>`: the app pod reaches the lab registry before the policy and times out after it; from an in-cluster pod in `lab-client` the API answers `/readyz` 200 and accepts a write, Postgres is unreachable directly, an unrelated namespace is blocked, and both app pods stay Ready (probe traffic survives default-deny). `make smoke` cannot show any of this: port-forward bypasses NetworkPolicy |
| 4 | Attacker uses cloud credentials found in the pod | Short-lived credentials scoped to one storage container or prefix (designed against AWS first, then re-expressed for Azure) | **Not proven, no cloud resource exists.** The AWS account never became usable, and the Azure account available to the author is in a university-managed tenant that blocks the tooling needed to apply anything, so the Azure design is at most written and statically checked, never applied |
| 5 | SRE view: SLO burn, scripted recovery to the fixed `v2` image, credential rotation | Prometheus/Alertmanager/Grafana, rollout | **Proven locally, end to end in one committed run** (`make incident RUN=r1`, `evidence/r1/summary.md`; SLO half also `make monitoring`, `make test-slo`): availability 99.5% (budget shown since the series began, 2 days at most) and p99 latency under 500 ms, five alerts. One live run (`evidence/slo-t1/`, single sample, 15 s scrape): failure injected by refusing new connections to the lab database. The API pod went NotReady 14 s later; `ApiErrorBudgetBurn` was pending at +33 s and firing at +2 min 33 s. It then went **inactive at +5 min 19 s while the pod was still NotReady**, because a NotReady pod leaves the Service, user traffic stops and the traffic-derived ratio goes empty rather than red. `ApiDown` (a probe-failure alert that does not depend on user traffic) was firing from +2 min 46 s and stayed firing until the pod recovered, which is why it exists. **Exercised live: `ApiErrorBudgetBurn`, `ApiLatencyBudgetBurn` (first live proof, in the incident run: 16 CPU burners inside the pod's 250m limit pushed the 5-minute p99 of `POST /transfers` to 0.98 s before the old pod's database sessions were cut, with 5-minute availability exactly 1.0 until then, so the burn slowed requests without failing them), `ApiDown` (`slo-t1` only; it did NOT fire in the incident run), `ApiNoTraffic`. Covered by `promtool` unit tests only, never fired live: `ApiRequestsCanceledHigh`.** Recovery: the fixed `v2` image by signed digest, DB credential rotated with the old sessions terminated, measured in the incident run (see "Run the incident" and `evidence/r1/summary.md`) |
| 6 | Blameless postmortem, incident-notice draft, control-to-ISO 27001 table | Docs from the real timeline | **Written from the committed evidence of run `r1`**: [postmortem](docs/postmortem-r1.md), and [control mapping plus an incident-notice draft shaped like POJK 11/POJK.03/2022 Article 60](docs/compliance-map.md). They are documents, not proof of anything: the mapping states what each mechanism does NOT show, and no compliance, audit or certification is claimed |

## Run phase 1

Needs Windows with WSL2 (Ubuntu) or Linux, Docker, `make`, `curl`. Docker's VM needs about 8 GB; idle kind is about 650 MiB, with Falco about 960 MiB (spike 01, 02). Run from the WSL filesystem view of the repo.

```bash
make doctor            # checks WSL, Docker, memory, BTF, pinned tools
make tools             # kind, kubectl, helm, cosign, kyverno into .bin/ (sha256 checked against tools.env)
make up                # kind + registry, Kyverno + policies, build v1, sign by digest, deploy API + Postgres
make demo-admission    # tries bad pods in namespace lab, asserts each deny reason; non-zero on any mismatch
make smoke             # two accounts, one transfer, asserts both balances
```

Without a cluster: `make test` (unit tests), `make test-int` (against a throwaway Postgres), `make test-policies` (Kyverno policy tests, offline), `make check-images`. `make down` deletes the cluster.

`make up` writes `.env` (database password, gitignored, never printed). It does not create the cosign key: `make sign` reads `.keys/cosign.key` and `.keys/cosign.password`, which are gitignored and exist only on the author's machine. The committed `policies/cosign.pub` is the matching public key. To run `make up` from a fresh clone, generate your own pair (`cosign generate-key-pair --output-key-prefix .keys/cosign`, see spike 03) and replace the key in `policies/verify-signature.yaml` and `policies/cosign.pub`; otherwise the signing step fails. Making this one command is not done.

## Run the attack (stages 1 to 3)

Needs phase 1 running plus `make falco`. Stage 1 needs the `v1` image (the default from `make up`).

```bash
make attack RUN=t1                       # warm-up canary, stages 1 to 3, evidence under evidence/t1/
python3 scripts/timeline.py report t1    # MTTD, MTTR
make selfcheck                           # MTTD/MTTR arithmetic fixtures, no cluster (also a CI gate)
```

The script refuses any kube context but `kind-incident-lab`, attacks only this lab's own API, and leaves `deploy/networkpolicy.yaml` applied afterwards. Run ids are single-use. MTTD is the first lab-rule alert (by Falco event time) at or after the stage-1 start mark, so it is a sensor-latency floor and not attacker dwell time, time-to-human or Telegram delivery; `report` prints that caveat, the Sidekick-receipt minus event-time delta, and a WARN if the delta exceeds 1 s (Falco event time can drift after a host sleep). `make attack` exits non-zero if nothing was detected. The run first loops a harmless canary until Falco alerts, so Falco's 5 to 40 s warm-up never lands in the measurement. Without a restore mark (`make incident` writes it, `make attack` alone does not) `report` prints `MTTR: not restored`. Committed per run: Kyverno denial texts, the stage-3 before/after lines (with restart counts, so a pre-existing restart is labelled as such), the Falco alerts (image digests replaced by `<digest>`; `image.txt` holds the signed image reference that ran) and the earliest alert. Only the API has httpGet probes, so only it exercises kubelet-to-pod traffic under default-deny; Postgres probes are `exec`, which a NetworkPolicy cannot affect. `make up` applies the policy at the end (`make netpol`). Raw responses stay in the gitignored `evidence/<run>/raw/`, and the script fails if the DB password or a connection string appears anywhere under `evidence/<run>/`.

## Run the incident (stages 1 to 3 and 5)

Needs phase 1 running, `make falco`, `make monitoring`, and the pre-incident state (the vulnerable `v1` deployed).

```bash
make incident RUN=r1          # about 25 to 35 minutes; evidence/r1/summary.md at the end
make incident-reset           # back to v1 for a repeat run (then wait for the Api* alerts to clear)
make smoke                    # after a run: the fixed v2 serves
```

What it does, in order: steady `POST /transfers` load from the in-cluster `lab-client` pod (`scripts/load.sh`; a port-forward would bypass the NetworkPolicy and is not user traffic) -> `scripts/attack.sh` (Falco warm-up canary, stages 1 to 3) -> bounded CPU burners started in the compromised container through the same `/diag` injection, held until `ApiLatencyBudgetBurn` fires (or `INCIDENT_HOLD_MAX` seconds) -> `scripts/recover.sh` -> wait until the SLO query is back inside budget -> wait for every `Api*` alert to clear -> final-state checks, evidence scrub, `summary.md`. The script refuses any kube context but `kind-incident-lab`, stops load and the alert sampler on exit, and writes an INCOMPLETE summary if it dies half way.

**The fix (`scripts/recover.sh`)**: sign and push the `v2` image, rotate the Postgres password with `ALTER ROLE` through `kubectl exec` psql (Postgres is not restarted: its data is an emptyDir), write the new password to `.env` and Secret `db`, `pg_terminate_backend` every session of the role (otherwise the compromised pod's live connection would keep the old credential alive), roll `v2` by signed digest, verify. It shows, in `evidence/<run>/recovery.txt`, that a simulated attacker session holding the old password is killed, that the old password is rejected on a TCP login, that the old pod is gone and that no api pod is older than the Secret patch. The password never goes on a command line or into the evidence.

**`make up` after recovery keeps `v2`.** `make up` deploys `API_VERSION`, which defaults to the content of the gitignored `.api-version` (written by `recover.sh`), else `v1`. `make up API_VERSION=v1` or `make incident-reset` returns to the vulnerable state. A fresh clone has no `.api-version`, so it starts at `v1`.

**What MTTR means here.** MTTR = the `restore` mark minus the stage-1 start. `restore` is written only when the API serves from the fixed `v2` image by signed digest with the rotated credential (that is `contain-done`, after all `recover.sh` checks passed) AND, on two consecutive polls at least 10 s apart after that, availability over the last 5 minutes is inside the 0.5 % budget, p99 of `POST /transfers` is at most 500 ms and `ApiDown` is not active; the mark carries the time of the first of the two. It is therefore not the moment the attacker lost access (`contain-done`), and it contains the 5-minute rate window of the SLO queries. Detect-to-contain (`contain-start` minus the first Falco alert) includes a deliberate hold of the scripted responder, so it is not a response-time benchmark; containment duration is the figure for the fix itself. MTTR starts at the ATTACK start (stage 1), not at detection, and is the sum of a scripted wait, the fix and a window drain (split below).

**Measured, run `r1`** (one committed run, one machine; full tables and timestamps in [evidence/r1/summary.md](evidence/r1/summary.md)):

| Measure | Value |
|---|---|
| MTTD (first Falco alert after the stage-1 start) | 0.018 s |
| Detect-to-contain (`contain-start` minus first alert; includes the deliberate scripted wait for the latency alert) | 230.9 s |
| Containment duration (`contain-start` to `contain-done`, the fix itself) | 42.9 s |
| MTTR (`restore` mark minus the stage-1 ATTACK start, not detection; definition above) | 550.3 s = 230.9 s to `contain-start` (66.5 s of stages 1 to 3, then 164.5 s of burn during which the scripted responder deliberately WAITS for the latency alert) + 42.9 s of fix + 276.4 s of SLO-window draining (`contain-done` to `restore`: no work is done, the 5-minute SLI window empties; about half of the MTTR). The `restore` mark is back-dated to the first of two confirming polls |
| Window 5xx ratio vs the 0.5 % budget ratio (NOT a monthly or 30-day budget figure) | 0.730 % 5xx = 146 % of the 0.5 % ratio (about 20 5xx of about 2683 requests, `increase()`, extrapolated) |
| Peak p99 / lowest 5-minute availability | 1.17 s at 18:04:49 / 0.982 at 18:09:19. Neither is the burn's own worst case: the p99 peak came after the session cut, and the availability low came after the fix, while the 5-minute window was draining (a window artefact, not the worst moment) |

Alerts in that run (times relative to the stage-1 start): `ApiLatencyBudgetBurn` pending +100 s, firing +218 s, cleared +534 s. From the `burn-start` mark that is pending after about 33 s and firing after about 151 s: each is the first sampler poll that saw the state, so it is accurate to the ~5 s poll plus the 15 s rule evaluation, not to the rule's own firing instant. `ApiErrorBudgetBurn` pending +263 s, firing +383 s, cleared +549 s. It fired 109 s AFTER `contain-done` because it went pending at the first poll whose 5-minute window held the 5xx (+263 s) and the rule's `for: 2m` then set the fire time (+383 s); the 5-minute window explains the later clear, not the fire time. The 5xx came from cutting the old pod's database sessions before v2 was Ready (the containment order, disclosed in the summary), not from the CPU burn: 5-minute availability was exactly 1.0 on every poll until 18:04:44 and first fell below 1.0 at 18:04:49, after the `sessions-terminated` mark at 18:04:29. `ApiDown` and `ApiRequestsCanceledHigh` did not fire: the polls never saw the pod NotReady and no request was canceled, so the probe-timeout gap in docs/decisions.md did not matter in this run. `ApiNoTraffic` fired (and cleared) only before the load started. A pre-run test with 3 burners (not committed, no evidence file) did not visibly slow the pod; the run used 16, which is the default.

A first attempt failed on two script defects (a wrong NetworkPolicy check and a digest in a Kyverno denial text), was fixed and re-run; only the second run is committed. This is one committed run, not a distribution.

Repeat run: `make incident-reset`, wait for the `Api*` alerts to clear (`ApiNoTraffic` is expected while nothing generates load), then `make incident RUN=<new id>`. Run ids are single-use; every run rotates the DB password again. `make down` also deletes `.api-version`, so a rebuilt cluster starts at v1 again (otherwise `make down && make up` would deploy v2 and `make attack` stage 1 would have nothing to inject into). Dry runs are safe: `make -n up` no longer touches `.api-digest` (the signing line that contains `$(MAKE)`, which GNU make executes even under `-n`, has no side effects of its own; before that split it overwrote `.api-digest` with an empty digest).

Tuning: `INCIDENT_BURNERS` (default 16), `INCIDENT_HOLD_MAX`, `INCIDENT_BASELINE`, `LOAD_LOOPS`. `make selfcheck` (a CI gate, no cluster) covers the MTTD/MTTR arithmetic, the alert-episode logic, the summary renderer and the evidence scrub.

## SLO and monitoring (stage 5, first half)

```bash
make test-slo     # promtool (pinned Prometheus image, no host install): rule syntax + unit tests, offline, a CI gate
make monitoring   # Prometheus + Alertmanager + Grafana in namespace `monitoring`; fails unless the API and Falcosidekick targets are UP
kubectl -n monitoring port-forward svc/grafana 3000:80    # user admin, password GRAFANA_ADMIN_PASSWORD in .env
```

- **Metrics** (`internal/api/metrics.go`, hand-rolled, no client library): `http_requests_total{route,code}`, `http_request_duration_seconds` (a `le="0.5"` bucket is the 500 ms latency threshold), `http_requests_canceled_total{route}`. `route` is the mux pattern (`GET /accounts/{id}`), unmatched paths are one `unmatched` label, so scanners cannot grow cardinality.
- **What burns the budget:** only 5xx. 409 (insufficient funds) and 422 (invalid) are business outcomes and 400 is a client error. `/healthz`, `/readyz` and `/metrics` are excluded from the ratio, and `/metrics` is never recorded at all. A request whose client disconnected (`context.Canceled`) is moved to its own counter and never reaches the SLO series, even though the handler wrote a 500.
- **Rules** (`monitoring/rules.yaml`, five alerts). `ApiErrorBudgetBurn`: 5xx ratio over the 0.5% budget for 5 min, `for: 2m`. `ApiLatencyBudgetBurn`: p99 of `POST /transfers` over 500 ms (a slow, CPU-starved API with no 5xx). `ApiDown`: scrape target missing or down, or more than half of the kubelet `/readyz` probes failing; it does not depend on user traffic, because a pod that fails readiness leaves the Service and the 5xx ratio then goes empty instead of high. `ApiNoTraffic` (warning): no user requests for 5 min; a traffic-derived SLI cannot tell idle from unreachable, so it also fires when nothing generates load (the incident run keeps `scripts/load.sh` running). `ApiRequestsCanceledHigh` (warning): over 20% of requests ended with the client gone; canceled requests stay out of the availability SLI, but a flood of them usually means the server is too slow, and a timeout-only failure would otherwise be invisible. `monitoring/tests/slo_test.yaml` covers each, plus 0.4% 5xx (quiet) and 0.6% (fires), a scanner flood of unmatched URLs that must neither burn budget nor mask real 5xx, and a CPU-burn shape (latency up, zero 5xx) where only the latency alert fires.
- **What the SLI cannot see:** idle versus unreachable (see `ApiNoTraffic`); requests the server never answers because the client timed out (only the canceled-share alert sees them); anything on routes not in `http_requests_total` (`/metrics`, probes, unmatched). `route="unmatched"` is excluded from the availability ratio so an unauthenticated scanner cannot dilute real 5xx. The first 5xx of a fresh pod is visible because the known route and code series are created at 0 at startup; a handler panic is counted as a 500 and then re-raised.
- **Querying the alerts** (for Task 12): Prometheus series `ALERTS{alertname=~"Api.*"}` (`alertstate` pending or firing), and Alertmanager `GET /api/v2/alerts` on `prometheus-alertmanager:9093` (empty list when everything is resolved). Task 12 should wait for `ApiLatencyBudgetBurn` and `ApiDown` as well as `ApiErrorBudgetBurn`: the CPU burn degrades latency, and a NotReady pod only shows up in `ApiDown`.
- **Install:** plain charts pinned in `tools.env` (`PROMETHEUS_CHART_VERSION`, `GRAFANA_CHART_VERSION`), images by digest, no operator, kube-state-metrics, node-exporter and pushgateway off, storage in emptyDir with 2 days of retention (so "30-day budget" is "since the series began" in this lab). Prometheus is scraped nowhere but the API pod and Falcosidekick. Measured cluster memory with the whole stack up: about 3.0 GiB used in WSL, kind node about 1.9 GiB of the 7.6 GiB Docker VM.
- **Secrets:** `make monitoring` works with no `.env`. It generates `GRAFANA_ADMIN_PASSWORD` into the gitignored `.env` (never printed; a missing trailing newline in `.env` is handled) and into a Kubernetes Secret. If `.env` has `TELEGRAM_TOKEN` and an integer `TELEGRAM_CHAT_ID`, the token goes into Secret `alertmanager-telegram` and Alertmanager reads it with `bot_token_file`; it is not in the helm values, the helm release Secret or the Alertmanager ConfigMap (`prometheus-alertmanager`, which the Prometheus ClusterRole can read cluster-wide). It is readable by anyone who can read Secrets in `monitoring`. The chat id is not secret and sits in that ConfigMap. Otherwise alerts are only in the Alertmanager API and log. Telegram delivery is not exercised (no token): the rendered config passes `amtool check-config` and the token is absent from `helm template` output, with a fake value.
- **NetworkPolicy:** the API ingress allow for `monitoring` is narrowed to the Prometheus server pod (namespace and pod selector in one rule). Checked live: the Prometheus target is UP and an arbitrary busybox pod in `monitoring` times out against the API, by pod IP and by Service name. `monitoring` itself has no NetworkPolicy and Kyverno does not cover it.

## What each spike proved

- [Spike 01, cluster and NetworkPolicy](docs/spikes/01-cluster-networkpolicy.md): kind's default CNI (kindnet) enforces default-deny ingress and egress plus one allow rule, so no Calico install is needed.
- [Spike 02, Falco](docs/spikes/02-falco.md): the `modern_ebpf` driver works on this WSL2 kernel, and events carry pod and container names. The stock "Terminal shell" rule needs a TTY, so a shell spawned by the `/diag` injection fires nothing; the lab needs its own rule.
- [Spike 03, Kyverno signature](docs/spikes/03-kyverno-signature.md): Kyverno verifies a cosign signature on an image in the plain-HTTP local registry with a static public key, with no Sigstore service involved.

Policy design and the exact deny rules are in [docs/decisions.md](docs/decisions.md).

## Proven / not proven

Proven:

- NetworkPolicy stage and end-to-end detection time (`make attack`, see "Run the attack"): outbound from the app works before the policy and times out after; in-cluster client in `lab-client` reaches the API, an unrelated namespace and a direct Postgres connection are blocked, both pods stay Ready. MTTD is measured from the stage-1 start to the first lab-rule alert: event-time basis, same-VM clock, single run, excluding the warm-up canary, alert delivery and human response. Not proven: the kubelet-probe survival was checked on this kindnet only, and MTTD here is one run on one machine, not a distribution.
- Admission control in namespace `lab`: unsigned images, other registries, privileged pods, added capabilities, root, missing limits, `hostPID`/`hostIPC`/`hostNetwork`, `hostPath`, `hostPort` and non-allowlisted volume types are denied, each with its own reason (`make demo-admission`, and offline `make test-policies`: 37 Kyverno CLI results plus a one-reason-per-fixture check). The signed, hardened API is admitted.
- Money invariant: zero or negative amounts, same-account, unknown-account and overdraft transfers change no balance; 2000 concurrent transfers conserve the total (unit tests, and Postgres integration tests).
- Falco stage 1 (`make falco`, `make events`): three lab rules on the `api` container (unexpected process, sensitive file read, unexpected outbound). The `/diag` injection with no TTY fires the process rule, which the stock "Terminal shell in container" rule does not. A padded payload past Falco's ~4096-byte cmdline truncation still alerts (the benign-`getent` exemption is capped at 253 characters); ordinary traffic and `make smoke` give zero lab-rule alerts. `make lint-falco` validates the rules offline and runs as the `falco-lint` CI job.
- `make check-images`: the `v2` image has no shell and its binary lacks the unsafe command string; `v1` has both. This is a CI gate, so the planted weakness cannot reach `v2`.

- SLO stage (see "SLO and monitoring"): the error-budget alert logic is unit-tested offline against synthetic series (`make test-slo`, a CI gate) and was seen firing and resolving live once, on a failure injected by refusing database connections. Not proven: the alerts under the real incident load (Task 12), a Telegram notification arriving, or a full 30-day window. The live evidence (`evidence/slo-t1/`) is a single sample of each transition.

Recovery (stage 5, `make incident RUN=r1`): the v1 pod was replaced by the signed v2 image, the DB password was rotated with `ALTER ROLE` (Postgres not restarted), the old sessions were terminated and a simulated attacker session holding the old password died with `terminating connection due to administrator command`, the pre-run password is rejected on a TCP login (the new one logs in), no api pod is older than the Secret patch, `make smoke` passes, and a plain `make up` keeps v2 (`.api-version`). MTTD, detect-to-contain, containment and MTTR are measured with the definitions above, in one committed run on one machine. `ApiLatencyBudgetBurn` fired live under the CPU burn.

Not proven (pending): stage 4 cloud identity (short-lived scoped credentials) and CloudTrail evidence (summary.md says "not yet recorded"); a real compliance posture (the mapping in `docs/compliance-map.md` is a lab's own reading of Annex A, not an audit, and the POJK notice is a practice draft that was never sent); `ApiRequestsCanceledHigh` live; Telegram delivery; that `ApiDown` covers a CPU-starved pod that cannot answer its probes (it was not NotReady in this run); a customer-visible recovery time (MTTR here is a property of the 5-minute SLI window). Screenshots of the Grafana dashboard for the run window are in `evidence/r1/` (`grafana-incident-*.png`, `grafana-final-state-panels.png`); Falco event screenshots are not included, the events themselves are in `evidence/r1/falco.jsonl`. Two things in them need reading with care: the Falco panel peaks near 170 alerts per 5 minutes because the 16 CPU-burner processes each fire the rule (the attack itself is 16 alerts), and the summary tiles (error budget -1599 %, Falco total 698) are cumulative over the cluster's life, not this incident. See `evidence/r1/summary.md`. The running Postgres container still carries its original `POSTGRES_PASSWORD` env (read only by initdb; see docs/decisions.md).

By design, not gaps to fix: the API has no authentication, so anyone who can reach it can open accounts and move money. There are no idempotency keys, so a client retrying after a lost reply can double-spend. `/diag` on `v2` resolves names, which can map cluster-internal services and cause outbound DNS; that is reconnaissance help, and the NetworkPolicy and Falco stages are what answer it. Falco does not see DNS exfiltration through the allow-listed port 53, nor tunnelling out through the Postgres Service; see docs/decisions.md "Falco detector limits".


## Known differences from the design

- **Image signing is local and key-based.** `make up` signs the pushed digest with a cosign key kept in `.keys/` on the author's machine, and Kyverno trusts that one public key (`policies/cosign.pub`). This is a different trust root from [secure-batch-pipeline](https://github.com/v0rein/secure-batch-pipeline), where CI signs keylessly (GitHub OIDC, Fulcio, Rekor) and the signature says "this exact workflow built it". Here the signature says only "someone holding this key signed this digest": it proves nothing about the build, and whoever holds the key can sign anything. The upside is that it works offline in a kind cluster. CI in this repo builds the images and checks them but does not sign or push them.
- **Kyverno allows plain HTTP for registries controller-wide** (`allowInsecureRegistry`), needed for the local registry. Local lab only.
- **Integration tests run in CI on the GitHub runner's Docker** against a throwaway Postgres (`make test-int`); they need no cluster. Anything that needs the cluster (`make up`, `demo-admission`, `smoke`) runs locally only. CI has no cluster.
- **There is no cloud half.** Stage 4 (cloud identity) was designed against AWS, but the AWS account never became usable; the Azure account available to the author sits in a university-managed tenant whose policies block the command-line tooling and Cloud Shell, so nothing could be applied. No AWS or Azure resource exists for this repo, and nothing about cloud identity is proven by it.
- **Falco rules package is not fully pinned**: the chart pulls `falco-rules:5`, a moving major tag (spike 02).

## CI

`.github/workflows/ci.yml`, every job a real gate, aggregated by `ci-ok` (the required check on `main`). Actions are pinned by commit SHA, tools by version and sha256 or image digest, and the Go toolchain by image digest.

| Job | What it runs |
|---|---|
| `go-test` | `make test`, `make test-int` (pinned Postgres container), `make vet-unsafe` |
| `policy-test` | `make tools`, then `make test-policies` with the pinned Kyverno CLI, offline |
| `falco-lint` | `make lint-falco`: the pinned Falco image validates `falco/rules.yaml` offline (warnings fail, all three lab rules must exist and be enabled); selftests prove the linter rejects an empty and a broken file and every spelling of `enabled: false` |
| `slo-test` | `make test-slo`: the pinned Prometheus image runs `promtool check rules` and `promtool test rules` on `monitoring/`, plus the `.env` parser selftest of `scripts/monitoring.sh` |
| `gitleaks` | full history of `HEAD`, fails on any finding or zero commits scanned |
| `image-build` | builds `v1` and `v2` (no push), then `make check-images` |
| `govulncheck` | pinned `govulncheck` against the module, in the pinned Go image; fails on any reachable advisory, no ignore list |
| `ci-ok` | succeeds only if all of the above succeeded |

Runs on push to `main`, pull requests and Mondays (a new Go advisory should turn `main` red without a commit).
