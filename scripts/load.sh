#!/usr/bin/env bash
# Steady user traffic for the incident run: POST /transfers through the Service, from the in-cluster `lab-client`
# pod (a real client across a namespace boundary under the default-deny NetworkPolicy; a port-forward bypasses the
# policy and is not user traffic).
#   load.sh start    create two accounts, start LOAD_LOOPS closed loops (default 3, about 6 req/s while fast)
#   load.sh stop     kill every loop (idempotent)
#   load.sh status   how many loops run
# Why it exists: ApiNoTraffic fires on an idle API, and ApiLatencyBudgetBurn only sees POST /transfers.
# The wget read timeout (-T 30) is LONGER than the slowest possible answer (the API's WriteTimeout is 15 s), so a
# slowed request lands in the latency histogram instead of becoming a client cancel that only ApiRequestsCanceledHigh
# sees. Busybox wget -T is per read, not total: good enough for "longer than the slowed latency", not a deadline.
# No runaway loop: each loop checks a deadline of LOAD_MAX_SECS (default 3600), so it ends by itself if nobody calls
# stop (the incident script calls stop from a trap, and `status` shows leftovers). The loops live in the client pod,
# not on the host, so they survive the kubectl exec that started them. Refuses any kube context but the lab's.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export KUBECONFIG=$root/.kube/config PATH=$root/.bin:$PATH
CTX=kind-incident-lab
LOOPS=${LOAD_LOOPS:-3}
MAX=${LOAD_MAX_SECS:-3600}
URL=http://api.lab.svc:8080

ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$CTX" ] || { echo "load refused: kube context is '${ctx:-none}', expected '$CTX'" >&2; exit 2; }
[[ $LOOPS =~ ^[1-9][0-9]?$ && $MAX =~ ^[1-9][0-9]*$ ]] || { echo "load: LOAD_LOOPS (1-99) and LOAD_MAX_SECS must be integers" >&2; exit 2; }

incl() { kubectl -n lab-client exec client -- sh -c "$1"; }
count() { incl "pgrep -f 'lab-loa[d]-loop' | wc -l" | tr -d ' \r\n'; }

stop() {
  incl "pkill -f 'lab-loa[d]-loop'; true" >/dev/null 2>&1 || true
  # Verify: a loop that survived a failed stop is exactly the runaway this script must not leave behind.
  for _ in 1 2 3 4 5; do [ "$(count 2>/dev/null || echo x)" = 0 ] && { echo "load: stopped (0 loops)"; return 0; }; sleep 1; done
  echo "load: FAILED to stop, loops left: $(count 2>/dev/null || echo unknown)" >&2
  return 1
}

case "${1:-}" in
  start)
    kubectl -n lab-client get pod client >/dev/null 2>&1 || { echo "load: lab-client/client missing (make up)" >&2; exit 1; }
    stop >/dev/null
    field() { sed -n 's/.*"id":"\([^"]*\)".*/\1/p'; }
    mk() { incl "wget -q -T 10 -O- --header 'Content-Type: application/json' --post-data '{\"owner\":\"$1\",\"opening\":1000000000}' $URL/accounts" | field; }
    a=$(mk load-a); b=$(mk load-b)
    [[ $a =~ ^[0-9a-f]+$ && $b =~ ^[0-9a-f]+$ ]] || { echo "load: could not create the two accounts (is the API up?)" >&2; exit 1; }
    # The loop text goes to the pod as an ARGUMENT (no local shell quoting); the outer sh only detaches it with setsid.
    loop="end=\$((\$(date +%s) + $MAX)); while [ \$(date +%s) -lt \$end ]; do wget -q -T 30 -O /dev/null --header 'Content-Type: application/json' --post-data '{\"from\":\"$a\",\"to\":\"$b\",\"amount\":1}' $URL/transfers >/dev/null 2>&1; sleep 0.5; done"
    for i in $(seq "$LOOPS"); do
      kubectl -n lab-client exec client -- sh -c 'setsid sh -c "$1" lab-load-loop >/dev/null 2>&1 </dev/null &' x "$loop"         || { echo "load: failed to start loop $i" >&2; stop >/dev/null || true; exit 1; }
    done
    sleep 2
    n=$(count)
    [ "$n" -ge "$LOOPS" ] || { echo "load: expected $LOOPS loops, found $n" >&2; stop >/dev/null || true; exit 1; }
    echo "load: started $n loops (accounts $a -> $b, ends by itself after ${MAX}s)"
    ;;
  stop) stop ;;
  status) echo "load: $(count) loop process(es) running" ;;
  *) echo "usage: load.sh start|stop|status" >&2; exit 2 ;;
esac
