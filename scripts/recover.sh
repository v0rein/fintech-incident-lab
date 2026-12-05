#!/usr/bin/env bash
# recover.sh <run>: contain and fix the incident. The v1 pod was compromised (shell through /diag, the DB credential
# was readable from its environment), so the fix is the code AND the credential:
#   1  build, push and SIGN the v2 image (shell-less, safe /diag); Kyverno would deny an unsigned one
#   2  open a SIMULATED attacker session that holds the OLD password (so "the old session is dead" is a visible fact)
#   3  rotate: ALTER ROLE through kubectl exec psql on the local socket. Postgres is NOT restarted or rolled: its data
#      is an emptyDir, a recreated pod would lose every account and the schema in the middle of the incident
#   4  write the new password to .env and the Secret `db` (else `make down && make up` or a restart brings the old one back)
#   5  pg_terminate_backend every session of the role (the compromised pod's live pool, and the simulated attacker):
#      ALTER ROLE does not touch open sessions, so without this the old credential keeps working on live connections
#   6  deploy v2 by signed digest (new pods read the new Secret at start; a rollout restart if nothing rolled)
#   7  prove it: old password rejected, old sessions gone, old pod gone, no api pod older than the Secret patch, v2 by
#      signed digest, /diag injection refused, /readyz 200, make smoke
# Marks in the timeline: contain-start .. contain-done (written only if EVERY check passed). `.api-version` is set
# to v2, so a later `make up` keeps the fix.
# Never prints, logs or passes the password on a command line: it moves through mode-600 temp files and stdin only.
# Known leftover: the running Postgres container still has the OLD password in its own env (POSTGRES_PASSWORD, read
# at its start); only the initdb step uses it, and it cannot be refreshed without recreating the pod (emptyDir).
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export KUBECONFIG=$root/.kube/config PATH=$root/.bin:$PATH
CTX=kind-incident-lab
REG=kind-registry:5000
TL=$root/scripts/timeline.py

run=${1:-}
[[ $run =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "usage: recover.sh <run-id>" >&2; exit 2; }
ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$CTX" ] || { echo "recover refused: kube context is '${ctx:-none}', expected '$CTX'" >&2; exit 2; }

ev=$root/evidence/$run
mkdir -p "$ev/raw"
raw=$ev/raw/recover.log
: >"$raw"; : >"$ev/recovery.txt"
tmp=$(mktemp -d)
cleanup() {
  local rc=$?
  for f in "$tmp"/*; do [ -f "$f" ] && shred -u "$f" 2>/dev/null; done
  rm -rf "$tmp"
  # the simulated attacker's pgpass is removed inside the pod right after it connects; make sure no file is left
  kubectl -n lab exec deploy/postgres -- sh -c 'rm -f /tmp/pgpass.* /tmp/atk.out' >/dev/null 2>&1 || true
  [ "$rc" -eq 0 ] || echo "recover FAIL (exit $rc): no contain-done mark was written; see $raw" >&2
  if [ "$rc" -ne 0 ] && grep -q '"event": "rotated"' "$ev/timeline.jsonl" 2>/dev/null && ! grep -q '"event": "secret-patched"' "$ev/timeline.jsonl" 2>/dev/null; then
    echo "recover: the role password WAS rotated but the Secret db was not patched. The new password is in $root/.env.new (mode 600) if it was written before the stop:" >&2
    echo "         copy it into .env (DB_PASSWORD=...) and into Secret db, then restart the api pods. Do NOT run 'make up' first: it reads the OLD Secret and would restore the old password." >&2
  fi
  exit "$rc"
}
trap cleanup EXIT

# committed copy: 64-hex digests become <digest> and the ReplicaSet hash of pod names becomes <rs> (gitleaks flags both as
# generic-api-key); the 5-character pod suffix stays, so the old and the new pod remain distinguishable.
d64() { sed -E 's/[0-9a-f]{64}/<digest>/g; s/\b(api|postgres)-[0-9a-f]{8,10}-([a-z0-9]{5})\b/\1-<rs>-\2/g'; }
say() { printf '%s\n' "$*" >>"$raw"; printf '%s\n' "$*"; printf '%s\n' "$*" | d64 >>"$ev/recovery.txt"; }
die() { say "recover FAIL: $*"; exit 1; }
mark() { python3 "$TL" mark "$run" 5 "$1" >/dev/null || die "timeline mark $1"; }
ok() { say "   ok   $*"; }

# psql as the role on the LOCAL socket (hba: trust): used for the rotation itself and for catalog queries.
pg() { kubectl -n lab exec deploy/postgres -- psql -U lab -d lab -X -q -t -A -v ON_ERROR_STOP=1 "$@" </dev/null; }
# pgas <password-file> <application_name> <sql>: a TCP login that must present the password (hba: scram-sha-256).
# The password goes in on stdin, into a mode-600 pgpass file inside the pod that is removed right after the use.
pgas() {
  kubectl -n lab exec -i deploy/postgres -- sh -c 'umask 077; f=/tmp/pgpass.$$; { printf "*:*:*:lab:"; cat; echo; } >$f
    PGPASSFILE=$f PGAPPNAME=$1 psql -h $(hostname -i) -U lab -d lab -w -X -q -t -A -c "$2" 2>&1; rc=$?; rm -f $f; exit $rc' _ "$2" "$3" <"$1"
}

# ---------------------------------------------------------------- 0. what is running now
say "== recover run $run, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
old_pods=$(kubectl -n lab get pod -l app=api -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
[ -n "$old_pods" ] || die "no api pod in lab"
old_ip=$(kubectl -n lab get pod -l app=api -o jsonpath='{.items[0].status.podIP}')
old_image=$(kubectl -n lab get deploy api -o jsonpath='{.spec.template.spec.containers[0].image}')
say "current api pods: $(echo "$old_pods" | tr '\n' ' ') (pod IP $old_ip), image $old_image"
kubectl -n lab get secret db -o jsonpath='{.data.password}' | base64 -d >"$tmp/old"
[ -s "$tmp/old" ] || die "cannot read the current DB password from Secret db"
rv_before=$(kubectl -n lab get secret db -o jsonpath='{.metadata.resourceVersion}')
openssl rand -hex 16 | tr -d '\n' >"$tmp/new"
cmp -s "$tmp/old" "$tmp/new" && die "generated password equals the old one"

mark contain-start
say "== contain-start $(date -u +%H:%M:%S)"

# ---------------------------------------------------------------- 1. the fixed image, signed
say "== 1 build, push and sign v2"
make --no-print-directory image-v2 >>"$raw" 2>&1 || die "image-v2 build"
make --no-print-directory api-push API_VERSION=v2 >>"$raw" 2>&1 || die "push or sign of v2"
v2=$(cat .api-digest)
[[ $v2 =~ ^sha256:[0-9a-f]{64}$ ]] || die "no v2 digest"
cosign verify --key policies/cosign.pub --insecure-ignore-tlog=true "localhost:5001/api@$v2" >/dev/null 2>&1 || die "v2 digest does not verify against policies/cosign.pub"
ok "v2 image pushed and signed (cosign verify against the lab key passes)"
echo "$REG/api@$v2" >"$ev/image-after.txt"
mark v2-signed

# ---------------------------------------------------------------- 2. the stolen credential in use
say "== 2 open a simulated attacker session with the OLD password"
kubectl -n lab exec -i deploy/postgres -- sh -c 'umask 077; f=/tmp/pgpass.atk; { printf "*:*:*:lab:"; cat; echo; } >$f
  PGPASSFILE=$f PGAPPNAME=lab-old-credential-session setsid psql -h $(hostname -i) -U lab -d lab -w -X -q -t -A -c "select pg_sleep(1500)" >/tmp/atk.out 2>&1 </dev/null &
  sleep 2; rm -f $f' <"$tmp/old"
atk_pid=$(pg -c "select pid from pg_stat_activity where application_name='lab-old-credential-session' and state='active'")
[[ $atk_pid =~ ^[0-9]+$ ]] || die "the simulated attacker session did not connect with the old password"
ok "session pid $atk_pid is connected with the old credential and running a query"
pg -c "select pid, coalesce(host(client_addr),'socket'), coalesce(nullif(application_name,''),'-') from pg_stat_activity where usename='lab' and backend_type='client backend' and pid<>pg_backend_pid() order by pid" >"$tmp/sessions-before"
say "role sessions before rotation (pid|client|application): $(tr '\n' ' ' <"$tmp/sessions-before")"
n_old_pod=$(grep -c "|$old_ip|" "$tmp/sessions-before" || true)
[ "$n_old_pod" -ge 1 ] || die "no session from the compromised pod ($old_ip) found; cannot show it is cut"
ok "$n_old_pod live session(s) belong to the compromised pod"

# ---------------------------------------------------------------- 3. rotate (no Postgres restart)
say "== 3 rotate the role password with ALTER ROLE (Postgres is not restarted)"
# Persist the new password BEFORE the role changes: an interrupt after ALTER ROLE must not leave the only copy in a temp
# file that the cleanup shreds. .env.new is mode 600, gitignored (`.env.*`), and removed once .env and Secret db hold it.
printf 'DB_PASSWORD=%s\n' "$(cat "$tmp/new")" >"$root/.env.new"; chmod 600 "$root/.env.new"
printf "ALTER ROLE lab PASSWORD '%s';\n" "$(cat "$tmp/new")" >"$tmp/alter.sql"
kubectl -n lab exec -i deploy/postgres -- psql -U lab -d lab -X -q -v ON_ERROR_STOP=1 <"$tmp/alter.sql" >>"$raw" 2>&1 || die "ALTER ROLE"
t_rot=$(date -u +%Y-%m-%dT%H:%M:%SZ)
mark rotated
ok "ALTER ROLE executed at $t_rot"

# ---------------------------------------------------------------- 4. Secret and .env, new password only from here on
say "== 4 Secret db and .env"
touch .env
{ grep -v '^DB_PASSWORD=' .env || true; printf 'DB_PASSWORD=%s\n' "$(cat "$tmp/new")"; } >"$tmp/env.merged"; cat "$tmp/env.merged" >.env; chmod 600 .env
sed -n 's/^DB_PASSWORD=//p' .env | tail -n1 | tr -d '\n' | cmp -s - "$tmp/new" || die ".env does not hold the new password"
ok ".env rewritten with the new DB_PASSWORD (mode 600, value not shown)"
for i in 1 2 3; do
  kubectl -n lab create secret generic db --from-file=password="$tmp/new" --dry-run=client -o yaml | kubectl apply -f - >>"$raw" 2>&1 && break
  [ "$i" -lt 3 ] || die "could not patch Secret db; the role HAS the new password and .env too: re-run the Secret step by hand from .env"
  sleep 2
done
kubectl -n lab get secret db -o jsonpath='{.data.password}' | base64 -d | cmp -s - "$tmp/new" || die "Secret db does not hold the new password"
rv_after=$(kubectl -n lab get secret db -o jsonpath='{.metadata.resourceVersion}')
sleep 2
t_secret=$(date +%s)
ok "Secret db patched: resourceVersion $rv_before -> $rv_after (value equals .env, not the old one)"
mark secret-patched
rm -f "$root/.env.new"   # .env and Secret db both hold the new password now

# ---------------------------------------------------------------- 5. cut the old sessions
say "== 5 terminate every session of the role"
pg -c "select pid from pg_stat_activity where usename='lab' and backend_type='client backend' and pid<>pg_backend_pid() order by pid" >"$tmp/pids"
killed=$(pg -c "select count(*) filter (where pg_terminate_backend(pid)) from pg_stat_activity where usename='lab' and backend_type='client backend' and pid<>pg_backend_pid()")
t_term=$(date -u +%Y-%m-%dT%H:%M:%SZ)
mark sessions-terminated
ok "pg_terminate_backend returned true for $killed session(s) at $t_term"
sleep 3
left=0
while read -r p; do
  [ -n "$p" ] || continue
  c=$(pg -c "select count(*) from pg_stat_activity where pid=$p"); [ "$c" = 0 ] || left=$((left + 1))
done <"$tmp/pids"
[ "$left" -eq 0 ] || die "$left of the old session pid(s) still exist after pg_terminate_backend"
ok "none of the $(grep -c . "$tmp/pids") old pids ($(tr '\n' ' ' <"$tmp/pids")) exists any more, including the simulated attacker $atk_pid"
c=$(pg -c "select count(*) from pg_stat_activity where usename='lab' and client_addr='$old_ip'")
[ "$c" = 0 ] || die "$c session(s) from the compromised pod $old_ip still open"
ok "no session from the compromised pod ($old_ip) is open"
sleep 1
atk=$(kubectl -n lab exec deploy/postgres -- cat /tmp/atk.out 2>&1 | tr '\n' ' ' | sed 's/  */ /g')
grep -qi 'terminating connection' <<<"$atk" || die "the simulated attacker client did not report a terminated connection: $atk"
ok "the simulated attacker's own client reports: $atk"
kubectl -n lab exec deploy/postgres -- rm -f /tmp/atk.out >/dev/null 2>&1 || true

say "== 5b the old password is rejected, the new one works (TCP login, scram)"
o=$(pgas "$tmp/old" lab-proof-old "select 1" || true)
grep -q 'password authentication failed for user "lab"' <<<"$o" || die "the OLD password was not rejected: $(echo "$o" | head -c 200)"
ok "old password: FATAL password authentication failed for user \"lab\""
n=$(pgas "$tmp/new" lab-proof-new "select 1") || die "the NEW password does not log in"
[ "$n" = 1 ] || die "new password login returned '$n'"
ok "new password: login ok"
fails=$(kubectl -n lab logs deploy/postgres --since-time="$t_rot" 2>/dev/null | grep -c 'password authentication failed' || true)
say "   info Postgres logged $fails failed password attempt(s) since the rotation (one is the check above; the Postgres log carries no client address, so the rest cannot be attributed: the count and timing are CONSISTENT with the old pod's pool reconnecting with the old password until the old pod was removed, which is an inference)"

# ---------------------------------------------------------------- 6. deploy v2 by signed digest
say "== 6 deploy v2 by digest"
make --no-print-directory api-apply >>"$raw" 2>&1 || die "api-apply (v2 rollout)"
echo v2 >"$root/.api-version"
# Make sure every pod started AFTER the Secret patch: env from a Secret is read only at container start.
stale=$(kubectl -n lab get pod -l app=api -o json | python3 -c '
import json,sys,calendar,time
t=int(sys.argv[1]); n=0
for p in json.load(sys.stdin)["items"]:
    if p["metadata"].get("deletionTimestamp"): continue  # the old pod while it drains is not a candidate
    c=calendar.timegm(time.strptime(p["metadata"]["creationTimestamp"],"%Y-%m-%dT%H:%M:%SZ"))
    if c<t: n+=1
print(n)' "$t_secret")
if [ "$stale" != 0 ]; then
  say "   $stale api pod(s) older than the Secret patch: rollout restart"
  kubectl -n lab rollout restart deploy/api >>"$raw" 2>&1 && kubectl -n lab rollout status deploy/api --timeout=180s >>"$raw" 2>&1 || die "rollout restart"
fi
for _ in $(seq 40); do
  left=0; for p in $old_pods; do kubectl -n lab get pod "$p" >/dev/null 2>&1 && left=$((left + 1)); done
  [ "$left" -eq 0 ] && break; sleep 3
done
[ "$left" -eq 0 ] || die "old pod(s) still exist: $(echo "$old_pods" | tr '\n' ' ')"
mark old-pod-gone
ok "old pod(s) gone: $(echo "$old_pods" | tr '\n' ' ')"

# ---------------------------------------------------------------- 7. verify
say "== 7 verify"
kubectl -n lab rollout status deploy/api --timeout=120s >>"$raw" 2>&1 || die "deploy/api not rolled out"
pods=$(kubectl -n lab get pod -l app=api -o json)
printf '%s' "$pods" | python3 -c '
import json,sys,calendar,time
t=int(sys.argv[1]); v2=sys.argv[2]; bad=[]
items=json.load(sys.stdin)["items"]
if not items: bad.append("no api pod")
for p in items:
    n=p["metadata"]["name"]; cs=p["status"]["containerStatuses"][0]
    c=calendar.timegm(time.strptime(p["metadata"]["creationTimestamp"],"%Y-%m-%dT%H:%M:%SZ"))
    if not cs["imageID"].endswith("@"+v2): bad.append(n+": imageID is not the signed v2 digest")
    if not cs["ready"]: bad.append(n+": not Ready")
    if c<t: bad.append(n+": created before the Secret patch, it may hold the old password")
    for e in p["spec"]["containers"][0].get("env",[]):
        if e["name"]=="DB_PASSWORD" and "valueFrom" not in e: bad.append(n+": DB_PASSWORD is a literal in the pod spec")
    print("pod %s image=v2-by-digest ready=%s restarts=%s created_after_secret_patch=%s" % (n, cs["ready"], cs["restartCount"], c>=t))
if bad: print("BAD: "+"; ".join(bad)); sys.exit(1)' "$t_secret" "$v2" >"$tmp/podcheck" 2>&1 || { cat "$tmp/podcheck" | d64 >>"$ev/recovery.txt"; die "pod check: $(cat "$tmp/podcheck")"; }
while read -r l; do ok "$l"; done <"$tmp/podcheck"
rv_now=$(kubectl -n lab get secret db -o jsonpath='{.metadata.resourceVersion}')
[ "$rv_now" = "$rv_after" ] || die "Secret db changed after the patch (resourceVersion $rv_after -> $rv_now)"
ok "Secret db resourceVersion unchanged since the patch ($rv_now): every api pod above started after it, so none carries the old password"
say "   note the check is on pod age and the Secret, not behaviour: the v2 container has no shell to read its env from, and the pgx pool fixes the password at start"
sleep 5
pg -c "select pid, coalesce(host(client_addr),'socket') from pg_stat_activity where usename='lab' and backend_type='client backend' and pid<>pg_backend_pid() and application_name not like 'lab-%'" >"$tmp/sessions-after"
if grep -q "|$old_ip\$" "$tmp/sessions-after"; then die "a session from the old pod IP $old_ip is open again"; fi
ok "role sessions now (pid|client): $(tr '\n' ' ' <"$tmp/sessions-after") ; none from the old pod IP $old_ip"

kubectl -n lab-client exec client -- sh -c 'wget -S -q -T 6 -O /dev/null http://api.lab:8080/readyz' >"$tmp/readyz" 2>&1 || true
grep -q 'HTTP/1.[01] 200' "$tmp/readyz" || die "/readyz from lab-client is not 200: $(tr '\n' ' ' <"$tmp/readyz" | head -c 200)"
ok "/readyz 200 from lab-client through the Service (under the default-deny NetworkPolicy)"
kubectl -n lab-client exec client -- sh -c 'wget -S -q -T 6 -O- --header "Content-Type: application/json" --post-data "{\"host\":\"localhost; id\"}" http://api.lab:8080/diag' >"$tmp/diag" 2>&1 || true
grep -q 'HTTP/1.[01] 400' "$tmp/diag" && ! grep -q 'uid=' "$tmp/diag" || die "the /diag injection is not refused by v2: $(tr '\n' ' ' <"$tmp/diag" | head -c 200)"
ok "the stage-1 injection (host=\"localhost; id\") is refused with HTTP 400 and runs nothing"
bash scripts/smoke.sh >"$tmp/smoke" 2>&1 || { cat "$tmp/smoke" >>"$raw"; die "make smoke failed: $(tail -n2 "$tmp/smoke" | tr '\n' ' ')"; }
ok "smoke: $(tail -n1 "$tmp/smoke")"

mark contain-done
say "== contain-done $(date -u +%H:%M:%S)"
echo "recover ok (run $run)"
