#!/usr/bin/env bash
# Offline: every bad-* fixture must fail with EXACTLY the one message in policies/tests/reasons.txt (and no other).
set -uo pipefail
cd "$(dirname "$0")/.."
out=$(kyverno apply policies/pod-hardening.yaml --resource policies/tests/pods.yaml 2>&1) || true
fail=0
while IFS='|' read -r name want; do
  case "$name" in ''|'#'*) continue;; esac
  msgs=$(awk -v n="lab/Pod/$name failed:" 'index($0,n){f=1;next} /^policy /{f=0} f&&/^[0-9]+ - /{print}' <<<"$out")
  if [ "$(wc -l <<<"$msgs")" -eq 1 ] && grep -qF -- "$want" <<<"$msgs"; then echo "ok   $name: $want"
  else echo "FAIL $name: want only \"$want\", got: $(tr '\n' ';' <<<"$msgs")"; fail=1; fi
done < policies/tests/reasons.txt
exit $fail
