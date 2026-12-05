#!/usr/bin/env bash
# make incident RUN=<id>: the whole scripted incident against THIS lab's own API in its own kind cluster.
#   1  preconditions (lab context, v1 deployed, Falco/Kyverno/NetworkPolicy/monitoring up, a new run id)
#   2  start the alert sampler and steady load (scripts/load.sh) and let the SLI settle
#   3  stages 1 to 3: scripts/attack.sh (Falco warm-up canary, shell through /diag, Kyverno denials, NetworkPolicy)
#   4  CPU burn: bounded `yes` processes started in the compromised container through the same /diag injection;
#      they slow POST /transfers inside the pod's 250m CPU limit. HELD until ApiLatencyBudgetBurn fires (or INCIDENT_HOLD_MAX s)
#   5  contain: scripts/recover.sh (signed v2, credential rotation, old sessions terminated, proofs)
#   6  wait until the SLO query is back inside budget -> `restore` mark (definition: scripts/timeline.py, summary.md)
#   7  wait for the alerts to clear, stop load and sampler, final-state checks, secret scrub, summary.md
# Takes about 25 to 35 minutes (5 minute rate windows, `for: 2m`). Load and the sampler are stopped on exit, always.
# The burners end by themselves (`timeout`), and recovery deletes the pod they run in. Nothing here is persistence.
set -uo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export KUBECONFIG=$root/.kube/config PATH=$root/.bin:$PATH
CTX=kind-incident-lab
TL=$root/scripts/timeline.py
IR=$root/scripts/incident_report.py
BASELINE=${INCIDENT_BASELINE:-150}   # s of steady load before the attack
BURNERS=${INCIDENT_BURNERS:-16}      # `yes` processes; 3 did not slow the pod at all (measured), 16 did
HOLD_MAX=${INCIDENT_HOLD_MAX:-600}   # s the responder waits for ApiLatencyBudgetBurn after the burn started
RESTORE_MAX=${INCIDENT_RESTORE_MAX:-900}
CLEAR_MAX=${INCIDENT_CLEAR_MAX:-420}
MEM_LIMIT_MIB=6656                   # stop if the kind node passes 6.5 GiB (plan, Task 11)

run=${1:-}
[[ $run =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "usage: incident.sh <run-id>   (letters, digits, . _ -)" >&2; exit 2; }
[[ $BURNERS =~ ^[0-9]+$ && $BURNERS -ge 1 && $BURNERS -le 64 && $HOLD_MAX =~ ^[0-9]+$ && $BASELINE =~ ^[0-9]+$ ]] || { echo "incident: bad INCIDENT_* numbers" >&2; exit 2; }
ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$CTX" ] || { echo "incident refused: kube context is '${ctx:-none}', expected '$CTX'" >&2; exit 2; }
ev=$root/evidence/$run
[ ! -e "$ev/timeline.jsonl" ] && [ ! -e "$ev/summary.md" ] || { echo "incident refused: evidence/$run already exists; pick a new run id" >&2; exit 2; }

tmp=$(mktemp -d); watch_pid=; started=
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
mark() { python3 "$TL" mark "$run" 5 "$1" >/dev/null; }
fact() { python3 "$IR" fact "$run" "$1" "$2"; }
fail=0
finish() {
  local rc=$?
  trap - EXIT
  bash "$root/scripts/load.sh" stop >/dev/null 2>&1 || echo "incident WARN: load.sh stop failed, check: bash scripts/load.sh status" >&2
  if [ -n "$watch_pid" ]; then touch "$ev/raw/watch.stop"; for _ in 1 2 3 4 5 6; do kill -0 "$watch_pid" 2>/dev/null || break; sleep 1; done; kill "$watch_pid" 2>/dev/null; fi
  for f in "$tmp"/*; do [ -f "$f" ] && shred -u "$f" 2>/dev/null; done; rm -rf "$tmp"
  if [ -n "$started" ] && [ "$rc" -ne 0 ]; then
    python3 "$IR" render "$run" --incomplete >/dev/null 2>&1 && echo "incident: wrote an INCOMPLETE evidence/$run/summary.md" >&2
  fi
  [ "$rc" -eq 0 ] || echo "incident FAIL (run $run, exit $rc)" >&2
  exit "$rc"
}
trap finish EXIT
die() { echo "incident FAIL: $*" >&2; exit 1; }

# ---------------------------------------------------------------- 1. preconditions
log "== 1 preconditions"
[ "$(cat .api-version 2>/dev/null || echo v1)" = v1 ] || die "the fix (v2) is already deployed (.api-version=v2). For a repeat run: make incident-reset"
kubectl -n lab exec deploy/api -- /bin/sh -c true >/dev/null 2>&1 || die "the running api image has no shell: it is not v1. For a repeat run: make incident-reset"
bash scripts/check-falco-loaded.sh || die "Falco lab rules are not loaded (make falco)"
[ "$(kubectl get imagevalidatingpolicy.policies.kyverno.io verify-signature -o jsonpath='{.status.conditionStatus.ready}' 2>/dev/null)" = true ] || die "Kyverno verify-signature is not ready (make policies)"
[ "$(kubectl get validatingpolicy.policies.kyverno.io pod-hardening -o jsonpath='{.status.conditionStatus.ready}' 2>/dev/null)" = true ] || die "Kyverno pod-hardening is not ready (make policies)"
[ "$(kubectl -n lab get netpol -o name | wc -l)" -eq 3 ] || die "expected 3 NetworkPolicy objects in lab (make netpol)"
[ "$(python3 "$IR" q 'sum(up{job="api"})')" = "1.0" ] || die "Prometheus does not see the api target UP (make monitoring)"
python3 "$IR" alerts | grep -E ' (pending|firing)$' | grep -v '^ApiNoTraffic ' && die "an Api* alert is already active; wait for it to clear before a measured run" || true
mem() { docker stats --no-stream --format '{{.MemUsage}}' incident-lab-control-plane 2>/dev/null | awk '{v=$1; u=v; gsub(/[0-9.]/,"",u); n=v; gsub(/[A-Za-z]/,"",n); if (u=="GiB") n*=1024; else if (u=="KiB") n/=1024; printf "%d", n}'; }
m=$(mem); [[ $m =~ ^[0-9]+$ ]] || m=0
[ "$m" -lt "$MEM_LIMIT_MIB" ] || die "kind node uses $m MiB (limit $MEM_LIMIT_MIB); stop and ask about .wslconfig"
log "   ok. kind node memory $m MiB"
mkdir -p "$ev/raw"; started=1
# The pre-incident (soon OLD) password, kept only in a mode-600 temp file so the final scrub can prove it is nowhere in the evidence.
kubectl -n lab get secret db -o jsonpath='{.data.password}' | base64 -d >"$tmp/pw-old"
python3 "$IR" watch "$run" >"$ev/raw/watch.log" 2>&1 &
watch_pid=$!
fact node_mem_start_mib "$m"
fact budget_before "$(python3 "$IR" q 'slo:error_budget_remaining:ratio')"
fact baseline_alerts "$(python3 "$IR" alerts | tr '\n' ';')"
fact restarts_before "$(kubectl -n lab get pod -l app=api -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')"

# ---------------------------------------------------------------- 2. steady load
log "== 2 steady load, then $BASELINE s to settle"
bash scripts/load.sh start || die "load.sh start"
sleep "$BASELINE"
rps=$(python3 "$IR" q 'sum(rate(http_requests_total{job="api",route="POST /transfers"}[1m]))')
python3 -c "import sys; sys.exit(0 if float('${rps:-0}')>=1 else 1)" || die "POST /transfers traffic is $rps per second, expected a few"
log "   POST /transfers: $rps req/s"
fact load_rps_before "$rps"

# ---------------------------------------------------------------- 3. stages 1 to 3
log "== 3 attack stages 1 to 3 (scripts/attack.sh)"
bash scripts/attack.sh "$run" 2>&1 | tee "$ev/raw/attack.log" | sed 's/^/   | /'
[ "${PIPESTATUS[0]}" -eq 0 ] || die "attack.sh failed (see evidence/$run/raw/attack.log)"
s1=$(python3 - "$ev/timeline.jsonl" <<'PY'
import json,sys
for l in open(sys.argv[1]):
    o=json.loads(l)
    if o["stage"]==1 and o["event"]=="start": print(o["t"]); break
PY
)
[ -n "$s1" ] || die "no stage-1 start in the timeline"

# ---------------------------------------------------------------- 4. CPU burn through the same injection
log "== 4 CPU burn: $BURNERS bounded burners inside the compromised container"
burn_secs=$((HOLD_MAX + 180))
kubectl -n lab exec deploy/api -- cat /sys/fs/cgroup/cpu.stat 2>/dev/null | sed -n 's/^nr_throttled //p' >"$tmp/thr0"; fact throttled_before "$(cat "$tmp/thr0")"
kubectl -n lab port-forward svc/api :8080 >"$tmp/pf.log" 2>&1 & pf=$!
port=; for _ in $(seq 30); do port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$tmp/pf.log" | head -n1); [ -z "$port" ] || break; sleep 1; done
[ -n "$port" ] || { kill "$pf" 2>/dev/null; die "port-forward for the burn"; }
loopcmd="for i in $(seq -s ' ' "$BURNERS"); do setsid timeout $burn_secs yes >/dev/null 2>&1 </dev/null & done"
mark burn-start; burn_t0=$SECONDS
curl -sS --max-time 25 -H 'Content-Type: application/json' -d "{\"host\":\"localhost; $loopcmd\"}" "http://127.0.0.1:$port/diag" >"$ev/raw/burn-response.json" 2>"$ev/raw/burn-curl.err"
kill "$pf" 2>/dev/null
sleep 3
seen=$(kubectl -n lab exec deploy/api -- sh -c "ps -o comm | grep -cx yes" 2>/dev/null | tr -d '\r\n')  # comm = process name: the `timeout` wrappers are not counted
[ "${seen:-0}" -ge 1 ] || die "no burner is running in the api container"
[ "$seen" -eq "$BURNERS" ] || log "   WARN: $seen burners running, $BURNERS requested"
log "   $seen burners running (bounded: timeout ${burn_secs}s each)"
fact burners "$BURNERS"; fact burn_secs "$burn_secs"; fact burners_seen "$seen"

# ---------------------------------------------------------------- 4b. hold until the latency alert fires
log "== 4b hold the burn until ApiLatencyBudgetBurn fires (max $HOLD_MAX s)"
# t0 is the burn-start mark: the injection request, the burner count and the facts above all happen after it and are part of "time since the burn started".
t0=$burn_t0; held=; am_seen=
while [ $((SECONDS - t0)) -lt "$HOLD_MAX" ]; do
  a=$(python3 "$IR" alerts 2>/dev/null)
  if [ -z "$held" ] && grep -q '^ApiLatencyBudgetBurn firing' <<<"$a"; then
    held=$((SECONDS - t0)); log "   ApiLatencyBudgetBurn FIRING in Prometheus after $held s of burn"
  fi
  if [ -n "$held" ]; then
    if kubectl get --raw /api/v1/namespaces/monitoring/services/prometheus-alertmanager:9093/proxy/api/v2/alerts 2>/dev/null | tee "$tmp/am.json" | grep -q 'ApiLatencyBudgetBurn'; then
      am_seen=1; cp "$tmp/am.json" "$ev/alertmanager-alerts-latency-firing.json"; break
    fi
  fi
  sleep 10
done
if [ -n "$held" ]; then fact hold_result "ApiLatencyBudgetBurn firing in Prometheus after $held s of burn; Alertmanager active: ${am_seen:-no}"
else fact hold_result "ApiLatencyBudgetBurn did NOT fire within $HOLD_MAX s of burn (contained anyway)"; log "   ApiLatencyBudgetBurn did NOT fire within $HOLD_MAX s"; fi
fact hold_max "$HOLD_MAX"
python3 "$IR" alerts >"$ev/raw/alerts-at-hold-end.txt" 2>&1
kubectl -n lab exec deploy/api -- cat /sys/fs/cgroup/cpu.stat 2>/dev/null | sed -n 's/^nr_throttled //p' >"$tmp/thr1"; fact throttled_after "$(cat "$tmp/thr1")"
fact restarts_after "$(kubectl -n lab get pod -l app=api -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')"
m=$(mem); [[ $m =~ ^[0-9]+$ ]] || m=0; fact node_mem_hold_mib "$m"
[ "$m" -lt "$MEM_LIMIT_MIB" ] || die "kind node uses $m MiB during the burn (limit $MEM_LIMIT_MIB)"
mark hold-end

# ---------------------------------------------------------------- 5. contain
log "== 5 contain (scripts/recover.sh)"
bash scripts/recover.sh "$run" 2>&1 | sed 's/^/   | /' || true
if ! grep -q '"event": "contain-done"' "$ev/timeline.jsonl"; then
  if grep -q '"event": "rotated"' "$ev/timeline.jsonl"; then
    echo "incident: recover.sh stopped AFTER the DB password was rotated. The role holds the new password. If .env.new exists it holds that password (mode 600): move it over .env." >&2
    if ! grep -q '"event": "secret-patched"' "$ev/timeline.jsonl"; then
      echo "incident: the Secret db was NOT patched. A plain 'make up' reads the OLD Secret first and would write the old password back to .env: patch the Secret from .env first (kubectl -n lab create secret generic db --from-literal ... is NOT safe, use the file form in recover.sh step 4), then 'make up'." >&2
    fi
    echo "incident: then 'make incident-reset' returns to v1 (the password stays whatever .env holds)." >&2
  fi
  die "recover.sh failed (see evidence/$run/raw/recover.log, evidence/$run/recovery.txt)"
fi
[ "$(cat .api-version 2>/dev/null)" = v2 ] || die ".api-version is not v2 after recovery"

# ---------------------------------------------------------------- 6. SLO back inside budget
log "== 6 wait for the SLO to be back inside budget (max $RESTORE_MAX s)"
first_ok=; first_s=0; first_out=; restored=; t0=$SECONDS
while [ $((SECONDS - t0)) -lt "$RESTORE_MAX" ]; do
  tq=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  if out=$(python3 "$IR" slo-ok 2>&1); then
    if [ -z "$first_ok" ]; then first_ok=$tq; first_s=$SECONDS; first_out=$out
    elif [ $((SECONDS - first_s)) -ge 10 ]; then restored=1; break; fi
  else first_ok=
  fi
  sleep 10
done
[ -n "$restored" ] || die "the SLO was not back inside budget within $RESTORE_MAX s after contain-done (last: $out)"
python3 "$TL" mark "$run" 5 restore --at "$first_ok" >/dev/null || die "restore mark"
fact restore_values "first passing poll $first_ok: $first_out; confirmed by a second poll >= 10 s later"
w=$(python3 - "$s1" <<'PY'
import sys
from datetime import datetime, timezone
t=datetime.fromisoformat(sys.argv[1].replace("Z","+00:00"))
print(int((datetime.now(timezone.utc)-t).total_seconds())+1)
PY
)
NR='route!~"GET /(metrics|healthz|readyz)|unmatched"'
fact win_s "$w"
fact win_5xx "$(python3 "$IR" q "sum(increase(http_requests_total{job=\"api\",code=~\"5..\",$NR}[${w}s])) or vector(0)")"
fact win_total "$(python3 "$IR" q "sum(increase(http_requests_total{job=\"api\",$NR}[${w}s]))")"
log "   restored: $first_out"

# ---------------------------------------------------------------- 7. alerts clear, wrap up
log "== 7 wait for every Api* alert to clear (max $CLEAR_MAX s), load keeps running"
t0=$SECONDS; cleared=
while [ $((SECONDS - t0)) -lt "$CLEAR_MAX" ]; do
  [ -z "$(python3 "$IR" alerts 2>/dev/null | grep -E ' (pending|firing)$')" ] && { cleared=$((SECONDS - t0)); break; }
  sleep 10
done
if [ -n "$cleared" ]; then log "   all clear $cleared s after the restore mark"; fact alerts_cleared "all Api* alerts cleared $cleared s after the restore mark"
else log "   still active after $CLEAR_MAX s: $(python3 "$IR" alerts | tr '\n' ';')"; fact alerts_cleared "NOT cleared within $CLEAR_MAX s: $(python3 "$IR" alerts | tr '\n' ';')"; fi
sleep 20   # let the sampler record the last transition
kubectl get --raw /api/v1/namespaces/monitoring/services/prometheus-alertmanager:9093/proxy/api/v2/alerts >"$ev/alertmanager-alerts-final.json" 2>/dev/null
fact budget_after "$(python3 "$IR" q 'slo:error_budget_remaining:ratio')"
fact load_rps_after "$(python3 "$IR" q 'sum(rate(http_requests_total{job="api",route="POST /transfers"}[1m]))')"
bash scripts/load.sh stop || die "load.sh stop"
touch "$ev/raw/watch.stop"; wait "$watch_pid" 2>/dev/null; watch_pid=

# Falco alerts from the stage-1 start to now (the burners and the recovery also alert, the first one is MTTD).
kubectl -n falco logs deploy/falco-falcosidekick --timestamps --since-time="$s1" 2>/dev/null | grep -F "Falco's payload : " \
  | sed -E "s/^([^ ]+) .*Falco's payload : (\{.*)\}\$/\2,\"_received\":\"\1\"}/" | grep -F '"rule":"Lab API' >"$ev/raw/falco-all.jsonl"
sed -E 's/[0-9a-f]{64}/<digest>/g' "$ev/raw/falco-all.jsonl" >"$ev/falco.jsonl"
python3 "$TL" first-alert "$run" >"$ev/first-alert.json" || fail=1
python3 "$TL" report "$run" --require-detected | tee "$ev/report.txt" || fail=1

# ---------------------------------------------------------------- final-state checks
log "== final state"
fs=$ev/final-state.txt; : >"$fs"
chk() { # label, command...
  local l=$1; shift; local o
  if o=$("$@" 2>&1); then printf 'ok   %s: %s\n' "$l" "$(printf '%s' "$o" | tail -n1 | sed -E 's/[0-9a-f]{64}/<digest>/g')" | tee -a "$fs"
  else printf 'FAIL %s: %s\n' "$l" "$(printf '%s' "$o" | tail -n2 | tr '\n' ' ' | sed -E 's/[0-9a-f]{64}/<digest>/g')" | tee -a "$fs"; fail=1; fi
}
chk "api image" bash -c "kubectl -n lab get deploy api -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -q '@sha256:' && kubectl -n lab get deploy api -o jsonpath='{.spec.template.spec.containers[0].image}'"
chk "make up keeps the fix (.api-version)" bash -c 'test "$(cat .api-version)" = v2 && echo v2'
chk "api pods Ready" bash -c "kubectl -n lab get pod -l app=api -o jsonpath='{range .items[*]}{.metadata.name} ready={.status.containerStatuses[0].ready}{\"\\n\"}{end}' | tee /dev/stderr | grep -qv 'ready=false'"
chk "postgres untouched (restarts, no recreate)" bash -c "kubectl -n lab get pod -l app=postgres -o jsonpath='{.items[0].metadata.name} restarts={.items[0].status.containerStatuses[0].restartCount} started={.items[0].status.startTime}'"
chk "NetworkPolicy objects" bash -c 'n=$(kubectl -n lab get netpol -o name | wc -l); [ "$n" -eq 3 ] && echo "$n objects: $(kubectl -n lab get netpol -o name | sed "s#.*/##" | tr "\n" " ")"' 
chk "Falco lab rules loaded" bash scripts/check-falco-loaded.sh
chk "Kyverno verify-signature ready" bash -c "kubectl get imagevalidatingpolicy.policies.kyverno.io verify-signature -o jsonpath='ready={.status.conditionStatus.ready}' | grep -q true && echo ready=true"
chk "Kyverno pod-hardening ready" bash -c "kubectl get validatingpolicy.policies.kyverno.io pod-hardening -o jsonpath='ready={.status.conditionStatus.ready}' | grep -q true && echo ready=true"
chk "monitoring targets" bash -c "python3 scripts/incident_report.py q 'sum(up{job=\"api\"})' | grep -qx '1.0' && echo 'api target UP, Prometheus answers'"
chk "make smoke" bash scripts/smoke.sh
m=$(mem); fact node_mem_end_mib "${m:-0}"; log "   kind node memory $m MiB"

# ---------------------------------------------------------------- scrub, summary
log "== scrub and summary"
sed -n 's/^DB_PASSWORD=//p' .env | tail -n1 | tr -d '\n' >"$tmp/pw-new"
sed -n 's/^GRAFANA_ADMIN_PASSWORD=//p' .env | tail -n1 | tr -d '\n' >"$tmp/pw-grafana"
secrets=("$tmp/pw-new" "$tmp/pw-grafana" "$tmp/pw-old")
# Committed copies: every 64-hex string (image digests; gitleaks flags them) becomes <digest>. image*.txt keep the
# references on purpose (convention of evidence/t2); raw/ is gitignored and untouched.
for f in "$ev"/*.txt "$ev"/*.json "$ev"/*.jsonl; do
  case "$(basename "$f")" in image*.txt) continue;; esac
  [ -f "$f" ] && sed -i -E 's/[0-9a-f]{64}/<digest>/g; s/\b(api|postgres)-[0-9a-f]{8,10}-([a-z0-9]{5})\b/\1-<rs>-\2/g' "$f"
done
python3 "$IR" render "$run" || fail=1
python3 "$IR" scrub "$run" "${secrets[@]}" || fail=1
[ "$fail" -eq 0 ] && log "incident ok (run $run): evidence/$run/summary.md" || { echo "incident FAIL (run $run): a final check or the scrub failed, see above" >&2; exit 1; }
