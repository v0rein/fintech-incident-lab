# fintech-incident-lab

A local lab that stages an incident against a small Go transfer API on a kind cluster, then measures time-to-detect and time-to-restore.
Admission control (Kyverno), runtime detection (Falco), network policy and an availability SLO are the controls under test.
Everything runs on one laptop (Windows + WSL2 + Docker); no cloud account is needed for the local phases.

## Proven / not proven

Work in progress. Proven so far, each with a note under `docs/spikes/`: NetworkPolicy is enforced by kind's default CNI (spike 01), Falco's modern eBPF probe runs on this WSL2 kernel and reports pod and container names (spike 02), and Kyverno verifies a cosign signature on an image in the local plain-HTTP registry using a static key, with no Sigstore service in the loop (spike 03). The transfer API conserves money under 2000 concurrent transfers, and `make check-images` proves the deliberate `/diag` weakness is compiled into the `v1` image only, never into `v2`.

Not proven yet: the incident itself (stages 1 to 3), the SLO burn and recovery, the AWS identity evidence, and the compliance mapping.

By design, not a gap to fix: there is no authentication, so anyone who can reach the API can open an account or move money between accounts they know the IDs of. There are no idempotency keys, so a client that retries after an ambiguous response (a commit that succeeded but whose reply was lost) can double-spend. `/diag` on `v2` resolves names, so it can map cluster-internal services and trigger outbound DNS; that is reconnaissance help, not SSRF, and the NetworkPolicy and Falco stages are what answer it.
