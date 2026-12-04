#!/usr/bin/env bash
# make smoke: two accounts, one transfer, assert both balances. Non-zero on ANY mismatch.
# Reaches the API through `kubectl port-forward` (kind.yaml has no NodePort mapping, and a
# port-forward needs no cluster change).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export KUBECONFIG=$root/.kube/config
KUBECTL=$root/.bin/kubectl
CTX=kind-incident-lab

die() { echo "smoke FAIL: $*" >&2; exit 1; }

ctx=$("$KUBECTL" config current-context 2>/dev/null || true)
[ "$ctx" = "$CTX" ] || { echo "smoke refused: kube context is '${ctx:-none}', expected '$CTX' (run make cluster)" >&2; exit 2; }

log=$(mktemp)
pf=
trap '[ -z "$pf" ] || kill "$pf" 2>/dev/null; rm -f "$log"' EXIT
"$KUBECTL" -n lab port-forward svc/api :8080 >"$log" 2>&1 &
pf=$!
port=
for _ in $(seq 30); do
  port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$log" | head -n1)
  [ -z "$port" ] || break
  kill -0 "$pf" 2>/dev/null || die "cannot reach svc/api in namespace lab (run make up): $(tr '\n' ' ' <"$log")"
  sleep 1
done
[ -n "$port" ] || die "port-forward to svc/api never became ready: $(tr '\n' ' ' <"$log")"
url=http://127.0.0.1:$port

call() { curl -fsS --max-time 5 -H 'Content-Type: application/json' "$@"; }
# Flat JSON from the API, no jq.
field() { sed -n "s/.*\"$1\":\"\\{0,1\\}\\([^\",}]*\\).*/\\1/p"; }

a=$(call -d '{"owner":"smoke-a","opening":1000}' "$url/accounts" | field id) || die "create account A"
b=$(call -d '{"owner":"smoke-b","opening":500}' "$url/accounts" | field id) || die "create account B"
[ -n "$a" ] && [ -n "$b" ] || die "account ids missing in response"
call -d "{\"from\":\"$a\",\"to\":\"$b\",\"amount\":300}" "$url/transfers" >/dev/null || die "transfer"

ba=$(call "$url/accounts/$a" | field balance) || die "read A"
bb=$(call "$url/accounts/$b" | field balance) || die "read B"
echo "A=$ba (want 700)  B=$bb (want 800)"
[ "$ba" = 700 ] && [ "$bb" = 800 ] || die "balance mismatch"
echo "smoke ok"
