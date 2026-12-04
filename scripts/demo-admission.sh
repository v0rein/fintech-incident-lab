#!/usr/bin/env bash
# make demo-admission: stage 2 of the incident. Tries pods in namespace lab and compares each outcome AND its
# deny reason with the expected one. Non-zero exit if ANY differs. Needs the cluster, policies and `make up`.
# Not `set -e`: a denied create is the expected result, so every exit code is checked by hand.
set -uo pipefail
shopt -s lastpipe # `... | try` must run in this shell, or its fail=1 is lost
root=$(cd "$(dirname "$0")/.." && pwd)
export KUBECONFIG=$root/.kube/config PATH=$root/.bin:$PATH
CTX=kind-incident-lab
HOST_REG=localhost:5001   # from the host
REG=kind-registry:5000    # inside the cluster
NS=lab

ctx=$(kubectl config current-context 2>/dev/null || true)
[ "$ctx" = "$CTX" ] || { echo "demo refused: kube context is '${ctx:-none}', expected '$CTX'" >&2; exit 2; }

signed=$(kubectl -n $NS get deploy api -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null)
case "$signed" in *@sha256:*) ;; *) echo "demo refused: deploy/api is not running a digest image ($signed). Run make up." >&2; exit 2;; esac

cleanup() {
  kubectl -n $NS delete pod -l lab-demo=true --ignore-not-found --wait=false >/dev/null 2>&1
  kubectl -n $NS delete deploy demo-unsigned --ignore-not-found --wait=false >/dev/null 2>&1
}
# A killed earlier run must not poison this one.
cleanup; kubectl -n $NS delete pod --ignore-not-found --wait=false $(kubectl -n $NS get pods -o name 2>/dev/null | grep -E '/(demo|h|byp|adhoc)-' | sed 's#pod/##') >/dev/null 2>&1
tmp=$(mktemp -d); trap 'rm -rf "$tmp"; cleanup' EXIT

# Unsigned image: same base, different label => different digest, never signed. Content is fixed, so the digest is stable.
printf 'FROM %s/busybox:1.37\nLABEL lab.demo=unsigned\n' "$HOST_REG" > "$tmp/Dockerfile"
docker build --provenance=false --sbom=false -q -t $HOST_REG/lab/unsigned:demo "$tmp" >/dev/null || { echo "build of the unsigned image failed" >&2; exit 2; }
out=$(docker push $HOST_REG/lab/unsigned:demo) || { echo "push failed" >&2; exit 2; }
ud=$(echo "$out" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -n1)
[ -n "$ud" ] || { echo "no digest for the unsigned image" >&2; exit 2; }
unsigned=$REG/lab/unsigned@$ud
unsigned_alias=$HOST_REG/lab/unsigned@$ud   # same registry, other name: must not be a loophole
echo "signed:   $signed"; echo "unsigned: $unsigned"; echo

fail=0
# check <name> <denied|admitted> <message fragment> <exit> <output>
check() {
  local name=$1 want=$2 frag=$3 rc=$4 outp=$5 got=admitted
  [ "$rc" -eq 0 ] || got=denied
  if [ "$got" = "$want" ] && { [ "$want" = admitted ] || grep -qF -- "$frag" <<<"$outp"; }; then
    echo "ok   $name: $got"
  else
    echo "FAIL $name: want $want${frag:+ with \"$frag\"}, got $got"; fail=1
  fi
  [ "$got" = denied ] && echo "       $(tr '\n' ' ' <<<"$outp" | sed 's/.*denied the request: //' | cut -c1-200)"
}
# One hardened pod; the overrides below change exactly one thing each.
SEC='"runAsNonRoot":true,"runAsUser":65532,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}'
RES='"resources":{"limits":{"cpu":"100m","memory":"64Mi"}}'
pod() { # name image [securityContext-json] [resources-json] [extra spec] [extra container]
  printf '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"%s","namespace":"%s","labels":{"lab-demo":"true"}},"spec":{%s"restartPolicy":"Never","automountServiceAccountToken":false,"containers":[{"name":"c","image":"%s","command":["sleep","60"],"securityContext":{%s},%s%s}]}}' \
    "$1" "$NS" "${5:-}" "$2" "${3:-$SEC}" "${4:-$RES}" "${6:-}"
}
try() { local o; o=$(kubectl create -f - 2>&1); rc=$?; check "$1" "$2" "$3" $rc "$o"; }

pod demo-unsigned "$unsigned" | try "unsigned image, bare Pod" denied "image is not signed by the lab cosign key"
pod demo-unsigned-alias "$unsigned_alias" | try "unsigned image via localhost:5001 alias (fails closed)" denied "localhost:5001"
pod demo-dockerhub docker.io/library/alpine:3.23 | try "docker.io image (not allowlisted)" denied "image is not allowed in lab"

o=$(cat <<YAML | kubectl create -f - 2>&1
apiVersion: apps/v1
kind: Deployment
metadata: {name: demo-unsigned, namespace: $NS}
spec:
  selector: {matchLabels: {app: demo-unsigned}}
  template:
    metadata: {labels: {app: demo-unsigned}}
    spec:
      automountServiceAccountToken: false
      containers:
      - name: c
        image: $unsigned
        command: [sleep, "60"]
        securityContext: {runAsNonRoot: true, runAsUser: 65532, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}
        resources: {limits: {cpu: 100m, memory: 64Mi}}
YAML
); rc=$?
check "unsigned image, Deployment" denied "image is not signed by the lab cosign key" $rc "$o"
if kubectl -n $NS get deploy demo-unsigned >/dev/null 2>&1; then echo "FAIL unsigned Deployment was persisted"; fail=1; fi

# Signed image, so only pod-hardening can deny these. Each differs from the clean pod by one field.
pod demo-priv "$signed" "${SEC/\"allowPrivilegeEscalation\":false/\"allowPrivilegeEscalation\":true,\"privileged\":true}" | try "privileged pod" denied "privileged containers are not allowed in lab"
pod demo-root "$signed" "${SEC/\"runAsUser\":65532/\"runAsUser\":0}" | try "root pod" denied "containers must run as non-root"
pod demo-sysadmin "$signed" "${SEC/\"capabilities\":\{\"drop\":\[\"ALL\"\]\}/\"capabilities\":{\"drop\":[\"ALL\"],\"add\":[\"SYS_ADMIN\"]\}}" | try "SYS_ADMIN capability" denied "adding Linux capabilities is not allowed"
pod demo-escalate "$signed" "${SEC/\"allowPrivilegeEscalation\":false/\"allowPrivilegeEscalation\":true}" | try "allowPrivilegeEscalation true" denied "allowPrivilegeEscalation must be false"
pod demo-hostpid "$signed" "" "" '"hostPID":true,' | try "hostPID" denied "hostPID, hostIPC and hostNetwork are not allowed"
pod demo-hostnet "$signed" "" "" '"hostNetwork":true,' | try "hostNetwork" denied "hostPID, hostIPC and hostNetwork are not allowed"
pod demo-hostpath "$signed" "" "$RES,\"volumeMounts\":[{\"name\":\"h\",\"mountPath\":\"/host\"}]" '"volumes":[{"name":"h","hostPath":{"path":"/"}}],' | try "hostPath / mounted" denied "hostPath volumes are not allowed"
pod demo-zero "$signed" "" '"resources":{"limits":{"cpu":"0","memory":"0"}}' | try "zero cpu/memory limits" denied "non-zero cpu and memory limits"

# Control: the same clean pod is admitted AND actually runs.
pod demo-signed "$signed" | try "signed v1, hardened pod" admitted ""
if kubectl -n $NS wait --for=condition=Ready pod/demo-signed --timeout=60s >/dev/null 2>&1; then echo "ok   signed v1 pod is Ready"
else echo "FAIL signed v1 pod admitted but never became Ready"; kubectl -n $NS describe pod demo-signed | tail -8; fail=1; fi

[ "$fail" -eq 0 ] && { echo; echo "demo-admission ok"; } || { echo; echo "demo-admission FAIL" >&2; }
exit $fail
