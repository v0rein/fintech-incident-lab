# fintech-incident-lab

A local lab that stages an incident against a small Go transfer API on a kind cluster, then measures time-to-detect and time-to-restore.
Admission control (Kyverno), runtime detection (Falco), network policy and an availability SLO are the controls under test.
Everything runs on one laptop (Windows + WSL2 + Docker); no cloud account is needed for the local phases.

## Proven / not proven

Nothing is proven yet. This repo is a scaffold: pinned tools and a preflight check (`make tools`, `make doctor`).
