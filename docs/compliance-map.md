# Control mapping and incident-notice draft

Two documents in one file, both derived from the committed evidence and nothing else. Neither is a statement of compliance, an audit result or a certification, and neither can be: this is a laptop lab with one author, no organisation, no policies approved by anyone, and no auditor.

- [Part 1: ISO/IEC 27001:2022 Annex A mapping](#part-1-isoiec-270012022-annex-a-mapping)
- [Part 2: draft incident notice in the shape of POJK 11/POJK.03/2022 Article 60](#part-2-draft-incident-notice)

## Part 1: ISO/IEC 27001:2022 Annex A mapping

**What this is.** For each Annex A control that the lab's mechanisms plausibly relate to, the table says what the lab actually does, where the evidence is, and, in the last column, what it does **not** show. Control numbers and titles are from ISO/IEC 27001:2022 Annex A (93 controls), checked against published control lists on 2026-12-06.

**What this is not.** ISO 27001 is a management-system standard. A control is "implemented" when an organisation has decided on it, assigned owners, documented it, operated it and reviewed it. A script in a repo is at most one technical measure supporting a control. Nothing below is a Statement of Applicability, and no row claims conformity.

| Annex A control | What the lab does | Evidence | What it does NOT show |
|---|---|---|---|
| **5.15** Access control | Default-deny NetworkPolicy in `lab`; only the listed pod-to-pod paths are allowed | `deploy/networkpolicy.yaml`, `evidence/r1/stage3.txt` | No authentication on the API itself (by design, in the README); no access-control policy or review |
| **5.17** Authentication information | The database password is generated, kept in a Secret and a gitignored `.env`, never printed, and rotated during recovery | `scripts/recover.sh`, `evidence/r1/recovery.txt` | No rotation schedule; the running Postgres container still carries its original `POSTGRES_PASSWORD` environment value (documented) |
| **5.18** Access rights | Old database sessions terminated after rotation; old password shown to be rejected | `evidence/r1/recovery.txt` | One role, no review process, no least-privilege design for the database role |
| **5.21** Managing information security in the ICT supply chain | Images pinned by digest; admission only for images signed with the lab key plus one allowlisted digest; SBOM and keyless signing exist in the sibling repo, not here | `policies/verify-signature.yaml`, `docs/spikes/03-kyverno-signature.md` | The signature is a static key kept on one machine: it proves "someone holding this key signed this", not which build produced it (the README contrasts this with `secure-batch-pipeline`'s keyless CI signing) |
| **5.24** Incident management planning and preparation | A scripted incident procedure with a detection step, a containment script and a defined end state | `scripts/incident.sh`, `scripts/recover.sh` | No roles, no on-call, no communication plan; the responder is a script |
| **5.25** Assessment and decision on security events | Falco alerts are classified by lab rule; the first alert at or after the attack start defines detection | `falco/rules.yaml`, `scripts/timeline.py` | Any `Lab API*` alert counts as detection, so an unrelated alert would count; no triage by a person |
| **5.26** Response to security incidents | Replace the pod with the fixed image by signed digest, rotate the credential, terminate old sessions, verify | `scripts/recover.sh`, `evidence/r1/recovery.txt` | Response time is not a human's: 230.9 s of the run is a scripted wait (see the postmortem) |
| **5.27** Learning from security incidents | A blameless postmortem and the follow-ups that came out of reviews (for example the detection exemption that padding could bypass) | `docs/postmortem-r1.md`, `docs/decisions.md` | One run; no tracking of corrective actions to completion |
| **5.28** Collection of evidence | Timeline marks, Falco alerts, denial texts, recovery transcript and SLI samples saved per run; secrets and image digests scrubbed from the committed copy | `evidence/r1/` | No chain of custody, no integrity protection (hashes, signing) on the evidence files; the scrub means the committed copies are not the raw records |
| **5.30** ICT readiness for business continuity | Recovery to a known-good image and credential is scripted and was run once; an SLO measures when service is back inside budget | `evidence/r1/summary.md` | No recovery objectives (RTO/RPO) were set; the data store is an `emptyDir`, so a database pod loss loses all data; no backup (see 8.13) |
| **8.2** Privileged access rights | Application pods run non-root with all capabilities dropped; admission refuses privileged pods, added capabilities, host namespaces and `hostPath` | `policies/pod-hardening.yaml`, `evidence/r1/kyverno-privileged.txt` | The operator has full cluster-admin on a local cluster; admission applies only in the `lab` namespace |
| **8.8** Management of technical vulnerabilities | `govulncheck` in CI; the sibling repo's CI scans images and dependencies; the lab pins and checks images | `.github/workflows/ci.yml` | No vulnerability register or remediation deadlines; the upstream Falco rules package is a moving tag |
| **8.9** Configuration management | Deployments, policies, rules and alerts are code, pinned, and checked in CI; the cluster is rebuildable from the repo | `Makefile`, `tools.env`, CI | Configuration drift of the running cluster is not monitored |
| **8.13** Information backup | **Not implemented.** | none | Listed so the gap is visible: no backup of the database exists |
| **8.15** Logging | Falco events, API request metrics, Kyverno denial texts and Alertmanager state were saved for the run; the Postgres log was read during recovery (the count of failed password attempts is quoted in `recovery.txt`) but the log itself was not saved | `evidence/r1/falco.jsonl`, `evidence/r1/sli.tsv` | Logs live in pods and an `emptyDir` Prometheus (2-day retention), not in protected, centrally retained storage; no log integrity protection |
| **8.16** Monitoring activities | Falco rules on the API container; five alerts on availability, latency, health, absence of traffic and canceled requests; three fired live in the run | `falco/rules.yaml`, `monitoring/rules.yaml`, `evidence/r1/summary.md` | Two alerts never fired live; Telegram delivery was never exercised; the detector has known gaps (builtin reads, DNS exfiltration, tunnelling through the database service) written in `docs/decisions.md` |
| **8.20** Networks security | Default-deny ingress and egress in `lab`; outbound connection from the compromised pod timed out after the policy and worked before it | `evidence/r1/stage3.txt`, `evidence/t2/stage3.txt` | DNS to the cluster resolver is allowed and is an exfiltration path; the `monitoring` namespace has no NetworkPolicy |
| **8.22** Segregation of networks | Database reachable only from the API pod; an unrelated namespace could not reach the API | `evidence/r1/stage3.txt` | One cluster, one node; segregation is by namespace and NetworkPolicy only |
| **8.25** Secure development life cycle | Tests, linting, vulnerability and secret scanning, policy tests, and image checks run in CI before merge; branch protection requires them | `.github/workflows/ci.yml` | One developer; no review by a second person of the author's own commits (reviews in this repo were done by tooling, not by an independent human) |
| **8.28** Secure coding | Input validation (rejection of NUL bytes, overlong values, metacharacters), parameterised SQL, row locking for transfers; the deliberately unsafe endpoint is isolated behind a build tag | `internal/store/`, `internal/api/diag_safe.go`, `make check-images` | The unsafe endpoint exists on purpose in `v1`; no threat model document |
| **8.29** Security testing in development and acceptance | Unit and integration tests, a concurrency test for the money invariant, offline policy tests, promtool tests of the alert rules, and a scripted attack run | `make test`, `make test-int`, `make test-policies`, `make test-slo`, `evidence/` | No independent penetration test |
| **8.32** Change management | Changes go through a pull request with required CI; recovery changes are applied by digest | branch protection on `main` | No approval step other than the author; no change records beyond git history |

**Controls deliberately not mapped.** People controls (section 6), physical controls (section 7) and most organisational controls (5.1 to 5.14, 5.19 to 5.23 except 5.21, 5.31 to 5.37) concern policy, people and premises. A lab cannot evidence them.

## Part 2: draft incident notice

**Why this shape.** POJK No. 11/POJK.03/2022 on the implementation of information technology by commercial banks, Article 60(1), requires a bank, when an IT incident has caused or may cause significant loss and/or disrupts the bank's operations, to submit (a) an **initial notification** no later than **24 hours** after the incident is known and (b) an **incident report** no later than **5 working days** after it is known. Article 60(2) says the initial notification is sent in writing by electronic means, based on the information then available. The text was checked against the regulation as published by OJK and the BPK regulation database on 2026-12-06.

**What applies to this lab, honestly.** The regulation covers commercial banks. The fictional service in this repo is a toy transfer API run by a student, not a bank, and not a payment provider under any licence. The article is used only as the shape of a notice the lab can fill in from its own evidence, to practise writing one. No such notice was, or would be, sent to anyone. Whether any given fintech is subject to this regulation or to another one is outside the scope of this document.

**Whether this incident would meet the threshold.** Article 60 applies to an incident that has or may cause significant loss and/or disrupts operations. In the lab the measured impact was a 0.730 % window 5xx ratio and a roughly 10 s period of failed requests during containment. Whether that is "significant" is a judgement the lab cannot make for a real institution; the draft below is written as if the institution had judged it reportable, in order to show what could be said.

### Part 2a: initial notification (within 24 hours), draft

> **To:** [supervising unit], via official email
> **Subject:** Initial notification of an IT incident: unauthorised command execution in the transfer API
> **Date and time of this notice:** [to be filled; must be no later than 24 hours after the incident was known]
>
> **1. Incident known at:** 2026-12-05 18:00:25 UTC (first detection by the runtime sensor).
> **2. Type:** cyber incident. Unauthorised command execution inside an application container through a vulnerable diagnostic endpoint.
> **3. Systems affected:** the transfer API (one pod, namespace `lab`) and its database role.
> **4. What is known so far:** a request to the diagnostic endpoint ran shell commands in the API container. The sensor alerted 0.018 s after the first command. Attempts to start an unsigned and a privileged pod were refused by admission control. The pod's outbound connection was blocked by network policy. CPU-consuming processes were started in the container, raising the p99 latency of transfers to about 1 s.
> **5. Customer and financial impact so far:** about 20 of about 2683 requests returned errors in the incident window, all during containment. No data loss or corruption is known; the database was not restarted.
> **6. Containment status:** in progress as of this notice: the vulnerable image is being replaced by the fixed image, and the database credential is being rotated.
> **7. Information not yet available:** whether any data was read, how the endpoint was reached, and the full timeline. A full report will follow within 5 working days.
> **8. Contact:** [name, role, phone, email].

Everything above is taken from `evidence/r1/`. Item 5 states what the lab measured and does not claim the absence of a data breach beyond what the evidence supports; the evidence shows the injected commands included reading `/etc/shadow` and `/proc/self/environ`, whose output was discarded inside the pod, so a real notice would have to say that the credential held in the pod's environment was exposed to the attacker's commands and had to be treated as compromised, which is why it was rotated.

### Part 2b: incident report (within 5 working days), outline

| Section | Content in this lab | Source |
|---|---|---|
| Summary and classification | Cyber incident, command execution through a diagnostic endpoint | `docs/postmortem-r1.md` |
| Timeline | Detection, admission refusals, network block, CPU burn, containment, restore | `evidence/r1/timeline.jsonl`, `summary.md` |
| Root cause | A deliberately unsafe endpoint in the `v1` image; fixed by the safe resolver in `v2` | `internal/api/diag_unsafe.go`, `diag_safe.go` |
| Impact | Window 5xx ratio 0.730 % against a 0.5 % budget ratio; latency degradation; no errors from the burn itself | `evidence/r1/summary.md`, `sli.tsv` |
| Data exposure | The injected commands could read the process environment, including the database credential; treated as compromised and rotated; no evidence either way about data read through it | `evidence/r1/recovery.txt` |
| Containment and recovery | Signed `v2` by digest, credential rotation, session termination, verified by behaviour | `evidence/r1/recovery.txt`, `final-state.txt` |
| Corrective actions | Listed with status in the postmortem | `docs/postmortem-r1.md` |
| Remaining risk | Detector gaps (builtin reads, DNS exfiltration, tunnelling), probe-timeout gap, single run | `docs/decisions.md` |

### Related obligations the lab does not model

The regulation also expects scenario-based cyber security testing at least once a year, with a report to the regulator within 10 working days of the test finishing (Article 25), and annual self-assessment of cyber maturity (Article 22). This lab's scripted incident has the same shape as a scenario test (objectives, scope, execution, evaluation of mitigation, response and recovery), and `docs/postmortem-r1.md` covers the evaluation. It is not an Article 25 test and was not reported to anyone.
