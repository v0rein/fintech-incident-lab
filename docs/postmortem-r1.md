# Postmortem: incident run `r1`

Blameless postmortem of one scripted incident against this lab's own API, in its own kind cluster (`make incident RUN=r1`). It is written from the committed evidence in [`evidence/r1/`](../evidence/r1/) and nothing else. Where the evidence does not say something, this document says so.

**Read this first.** This is a lab exercise, not a real incident: the "attacker" is a script, the "customers" are a load generator, there is no data of value, and the person who planted the weakness and the person who responded are the same author. What the exercise can show is whether the controls this repo builds detect, contain and recover from the specific, scripted attack, and how long that took on one machine. It cannot show how a real team would perform, and a single run is not a distribution. Every time below is UTC, 2026-12-05.

## Summary

A deliberately weak endpoint (`POST /diag` in the `v1` image) let the scripted attacker run shell commands inside the API pod. Falco detected the first command 0.018 s after it was sent. Kyverno refused the two pods the attacker tried to start (unsigned image, privileged). The NetworkPolicy stopped the pod's outbound connection and the pod-to-database path from other namespaces. The attacker then started 16 CPU-burner processes inside the pod, which pushed the p99 latency of `POST /transfers` to about 1 s with no 5xx errors and fired `ApiLatencyBudgetBurn` about 151 s after the burn started. The scripted responder then replaced the pod with the fixed `v2` image (signed, deployed by digest), rotated the database password, and terminated the old database sessions; that containment took 42.9 s. The SLO signals came back inside budget 550.3 s after the attack began, most of that being a deliberate wait and the 5-minute window of the SLO queries draining.

What this run does not show: stage 4 (use of cloud credentials found in the pod) was not run, because the lab has no cloud half that could be proven (see [Not covered](#not-covered)); `ApiDown` and `ApiRequestsCanceledHigh` did not fire in this run; and the response was scripted, so no human decision time is measured.

## Impact

Measured by the lab's own SLI, the incident window (stage-1 start to the restore check, 563 s) had about 20 5xx responses out of about 2683 user requests, a 0.730 % 5xx ratio against the 0.5 % budget ratio. That is a property of the window, not a monthly budget figure (the cluster's cumulative budget series was already far below zero from earlier test outages; see `evidence/r1/summary.md`, "Error budget").

All of the 5xx came from the containment step, not from the attack: availability was exactly 1.0 on every poll until 18:04:44 and first fell at 18:04:49, after the old pod's database sessions were terminated at 18:04:29.6 (`evidence/r1/sli.tsv`; the 5-minute availability metric only shows the effect on the next poll, 15 s scrape plus rule evaluation, so the 18:04:49 sample is when it became visible, not when the errors began). The CPU burn alone degraded latency (the 5-minute p99 of `POST /transfers` was 0.02 to 0.03 s for the first 30 s of the burn, first passed the 0.5 s SLO at 18:02:05, and peaked at 0.98 s before the cut, per `sli.tsv`) but produced no 5xx. No data check was made in this run. The scripted attacker did not touch the data, and Postgres was not restarted during the run (it shows one restart from before it, in `final-state.txt`), but transfers that failed during the session cut were never reconciled. Transfer integrity is covered by unit and integration tests, not by this run.

## Timeline

Times are from `evidence/r1/timeline.jsonl` and `summary.md`. `+s` is seconds after the stage-1 start (18:00:25.705).

| UTC | +s | What happened | Evidence |
|---|---|---|---|
| 18:00:17 | -8.5 | Warm-up canary starts, so the clock never begins inside Falco's start-up window | `timeline.jsonl` |
| 18:00:25.705 | 0.0 | Stage 1: the attacker sends a `/diag` request that runs shell commands in the pod | `timeline.jsonl` |
| 18:00:25.722 | +0.018 | First Falco alert (`Lab API unexpected process`), the shell started by the injection | `first-alert.json` |
| 18:00:25.8 to 18:00:28.5 | +0.1 to +2.8 | Stage 2: the unsigned-image pod and the privileged pod are both denied by Kyverno | `kyverno-unsigned.txt`, `kyverno-privileged.txt` |
| 18:00:28.5 to 18:01:29.3 | +2.8 to +63.6 | Stage 3: the pod's outbound connection times out under the NetworkPolicy; Postgres is unreachable from another namespace | `stage3.txt` |
| 18:01:32.157 | +66.5 | CPU burn starts (16 `yes` processes in the compromised container) | `timeline.jsonl`, `summary.md` |
| 18:02:05 | +100 | `ApiLatencyBudgetBurn` pending | `summary.md` alerts table |
| 18:04:03 | +218 | `ApiLatencyBudgetBurn` firing (about 151 s after the burn started) | `summary.md` |
| 18:04:16.609 | +230.9 | Containment starts (the scripted responder had been waiting for the alert) | `timeline.jsonl` |
| 18:04:21 to 18:04:29 | +235.7 to +243.9 | `v2` built, signed and pushed; the database password is rotated; the Secret is patched; the old database sessions are terminated | `recovery.txt` |
| 18:04:48 | +262.4 | Old pod gone | `timeline.jsonl` |
| 18:04:49 | +263 | Availability first shows the drop (metric lag after the sessions were cut at +244 s); `ApiErrorBudgetBurn` pending | `sli.tsv`, `summary.md` |
| 18:04:59.547 | +273.8 | Containment done: `v2` serving, old credential dead, smoke passes | `timeline.jsonl`, `recovery.txt` |
| 18:06:49 | +383 | `ApiErrorBudgetBurn` firing (pending plus `for: 2m`) | `summary.md` |
| 18:09:35.992 | +550.3 | Restore: SLO signals back inside budget on two polls at least 10 s apart (back-dated to the first) | `summary.md` |

## What went well

- **Detection was immediate for the scripted attack.** The lab's own Falco rule fired 0.018 s after the injection (the alert was logged by Falcosidekick; no person was notified, because delivery to a human was never exercised). The stock Falco shell rule would not have fired: it needs a TTY, and a shell started through the injection has none (`docs/spikes/02-falco.md`). This is a sensor-latency floor, not attacker dwell time or time to a human.
- **The attacker's second move was refused on its merits.** Both pods were denied by Kyverno, each by a different policy and with its own reason: the unsigned image by `verify-signature` and the privileged pod by `pod-hardening` (`kyverno-unsigned.txt`, `kyverno-privileged.txt`). `scripts/demo-admission.sh` asserts each deny reason separately, which is what shows neither policy is hiding behind the other.
- **Containment was checked by behaviour for the database side (the session, login and no-sessions-from-the-old-pod checks), and by pod age and the Secret for the claim that no pod still carries the old password.** The recovery script opens a simulated session with the old password, terminates it, shows the old password is rejected on a real TCP login and the new one works, and shows no session from the old pod's address remains (`evidence/r1/recovery.txt`).
- **The monitoring caught a failure the first version of the alerts would have missed.** An earlier version of the SLO alert resolved while a pod was still NotReady, because a NotReady pod leaves the Service and the traffic-derived ratio goes empty; `ApiDown` was added for that and `ApiLatencyBudgetBurn` for slow-but-not-erroring requests. The latter fired live in this run.

## What went badly, and what was learned

1. **Containment cost availability.** The script cuts the old pod's database sessions before the old pod is gone, on purpose (cut the attacker first). Legitimate requests that reached the old pod could fail from the cut (18:04:29.6). The evidence gives only an upper bound: availability was still exactly 1.0 at the 18:04:34, 18:04:39 and 18:04:44 samples, the `v2` pod was already Ready at 18:04:39 (pod table in `summary.md`), and the old pod was gone by the `old-pod-gone` mark at 18:04:48.1, so the period of failed requests was at most about 19 s. It could have been shorter: the pod table lists only state changes, so the old pod may have left the Service before it left the list. The exact duration was not measured: there is no per-request record of which pod served a request, and the 5-minute availability metric smooths it. All of the 0.730 % window ratio still comes from this step, because 5-minute availability was exactly 1.0 until 18:04:44. A real service would weigh this against a short period of attacker access; this lab chose to cut first and recorded the cost.
2. **The headline MTTR is mostly a wait.** Of the 550.3 s, 230.9 s is the time from the attack start to the start of containment (66.5 s of stages 1 to 3, then 164.5 s during which the scripted responder deliberately waited to observe `ApiLatencyBudgetBurn`), 42.9 s is the fix, and 276.4 s is the 5-minute SLO window draining. Quoting 550 s as "time to recover" would be wrong. The `restore` mark is back-dated to the first of two passing polls, and the definition is in `summary.md`.
3. **One error alert fired after the fix.** `ApiErrorBudgetBurn` reached firing 109 s after containment finished, because its 5-minute window still held the errors from the session cut, plus `for: 2m`. It was not a failure of the fix, but a reader of an alert feed would see it and need that explanation.
4. **The stage-3 control depends on the lab's own rule, not on a cloud service.** The outbound connection is stopped by the lab's NetworkPolicy; before the policy the same connection worked (`evidence/t2/stage3.txt` and `evidence/r1/stage3.txt`). Pods in this cluster do have general outbound internet, which an earlier note in the repo got wrong and later corrected (`docs/spikes/01-cluster-networkpolicy.md`).
5. **The detector has known gaps** (written down, not fixed): a shell builtin can read an environment variable without starting a process, so only the injected `sh` itself is visible; DNS exfiltration through an allowed port and tunnelling through the Postgres Service are not detected; any `Lab API*` alert counts as detection, so a stray `kubectl exec` during a measured run would count; and a CPU-starved pod that cannot answer probes may be visible to no alert (`docs/decisions.md`, "Falco detector limits and known gaps" and "Unresponsive pod").
6. **A detection rule once had a hole.** An exemption regex over `proc.cmdline` that was not length-bounded could be bypassed by a padded payload, because Falco truncates the field at about 4096 bytes. Found in review, fixed by bounding the host to 253 characters. It was re-tested live at padded sizes during that fix, but there is no committed test or fixture for it, so this is a statement by the author, not evidence in the repo.

## Root cause

The root cause of the exercise is the planted weakness itself: `internal/api/diag_unsafe.go`, compiled only with `-tags lab_unsafe` into the `v1` image, builds a shell command from request input. It is labelled as a deliberate lab weakness in the file header, and `make check-images` is a CI gate proving it is absent from the `v2` binary. The fix is the safe resolver in `diag_safe.go`, which spawns no process and rejects metacharacters, verified live: the same injection returns HTTP 400 against `v2` and runs nothing.

In a real incident the question would be why such an endpoint existed, who could reach it, and why it ran with access to a database credential in its environment. The lab does not model those organisational causes.

## Corrective actions

Already in place in this repo (several predate this run and were added after earlier test runs and reviews, not after this incident), with where to see it:

| Action | Where |
|---|---|
| Deploy the fixed image by signed digest, never a tag | `scripts/recover.sh`, `docs/decisions.md` (Deploy by digest) |
| Rotate the DB credential and terminate old sessions as part of recovery | `scripts/recover.sh`, `evidence/r1/recovery.txt` |
| Alert on slow-but-not-failing requests and on a down pod independent of traffic | `monitoring/rules.yaml`, `monitoring/tests/slo_test.yaml` |
| Bound detection exemptions against field truncation | `falco/rules.yaml` |
| A regression that puts the weakness into `v2` fails CI | `make check-images`, CI job `image build + check-images` |

Not done, and worth doing next (these are suggestions, not commitments):

- Count kubelet probe timeouts as probe failures in `ApiDown`, or alert on them separately (the documented gap).
- Group or inhibit the alert quartet so one outage produces one notification; with a real receiver it would otherwise be two or three messages per incident.
- Replace the scripted responder's fixed wait with a measured decision step, if the point is ever to measure response time.
- Run the exercise more than once and report a distribution.

## Not covered

- **Stage 4, use of credentials found in the pod.** Not run. No cloud half was built or proven, and no cloud resource exists for this lab. The cloud identity stage was designed against AWS; the author could not apply cloud infrastructure from the account that was available. Nothing about cloud identity is proven by this lab.
- **Stage 6 is this document.** It is derived from evidence, not from a second run.
- **Telegram delivery** was never exercised, and `ApiRequestsCanceledHigh` never fired live. `ApiDown` did not fire in this run (it fired live in the earlier `slo-t1` run).
- **Human response time.** The responder is a script.

## Evidence index

All under `evidence/r1/` unless stated: `summary.md` (generated, with definitions), `timeline.jsonl` (marks), `falco.jsonl` and `first-alert.json` (alerts; image digests replaced), `kyverno-unsigned.txt` and `kyverno-privileged.txt` (stage 2 denials), `stage3.txt` (NetworkPolicy before/after), `recovery.txt` (containment proofs), `final-state.txt` (healthy end state), `sli.tsv` (SLI per poll), `image.txt` and `image-after.txt` (images before and after), the Grafana screenshots, and `evidence/slo-t1/` (the earlier live run that exposed the NotReady blind spot).
