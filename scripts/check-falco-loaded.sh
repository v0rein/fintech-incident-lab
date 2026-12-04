#!/usr/bin/env bash
# Post-install guard for `make falco`: the RUNNING Falco pod must have the lab rules file mounted and all three
# lab rule names in it, and Falco must have loaded that file at startup. Checking the values file the Makefile
# just rendered proves nothing about the pod (a rendered-but-not-loaded install once silenced every lab rule).
# Needs only kubectl and the rule names from falco/rules.yaml. Exit non-zero, loudly, on any miss.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
f=/etc/falco/rules.d/lab-rules.yaml
die() { echo "falco-check FAIL: $*" >&2; exit 1; }

names=$(sed -n 's/^- rule: //p' "$root/falco/rules.yaml")
[ "$(printf '%s\n' "$names" | grep -c .)" -eq 3 ] || die "expected 3 rules in falco/rules.yaml"
live=$(kubectl -n falco exec ds/falco -c falco -- cat "$f" 2>/dev/null) || die "$f is not in the running Falco pod"
while IFS= read -r n; do
  grep -qxF -- "- rule: $n" <<< "$live" || die "rule '$n' missing from $f in the pod"
done <<< "$names"
# Captured first, no pipe into grep -q: with pipefail a closed pipe (SIGPIPE) would fail a passing check.
log=$(kubectl -n falco logs ds/falco -c falco 2>/dev/null) || die "cannot read the Falco log"
grep -aqF "$f | schema validation: ok" <<< "$log" || die "Falco log does not show $f loaded"
echo "falco-check ok: $f present in the pod with all 3 lab rules, loaded by Falco"
