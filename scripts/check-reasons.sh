#!/usr/bin/env bash
# Offline: every bad-* fixture must fail with EXACTLY the one message in policies/tests/reasons.txt (and no other).
set -uo pipefail
cd "$(dirname "$0")/.."
out=$(kyverno apply policies/pod-hardening.yaml --resource policies/tests/pods.yaml 2>&1) || true
fail=0
while IFS='|' read -r name want; do
  case "$name" in ''|'#'*) continue;; esac
  # Pod fixtures report as lab/Pod/<name>, the Deployment fixture as lab/Deployment/<name> (autogen path).
  msgs=$(awk -v p="lab/Pod/$name failed:" -v d="lab/Deployment/$name failed:" \
    'index($0,p)||index($0,d){f=1;next} /^policy /{f=0} f&&/^[0-9]+ - /{print}' <<<"$out")
  if [ "$(wc -l <<<"$msgs")" -eq 1 ] && grep -qF -- "$want" <<<"$msgs"; then echo "ok   $name: $want"
  else echo "FAIL $name: want only \"$want\", got: $(tr '\n' ';' <<<"$msgs")"; fail=1; fi
done < policies/tests/reasons.txt
exit $fail
