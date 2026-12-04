#!/usr/bin/env bash
# make demo-admission: stage 2 of the incident. Tries five things in namespace lab and compares each outcome
# with the expected one. Non-zero exit if ANY differs. Needs the cluster, policies and `make up` (signed api).
set -uo pipefail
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

# Unsigned image: same base, different label => different digest, never signed. Content is fixed, so the digest is stable.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"; kubectl -n $NS delete pod demo-signed demo-unsigned demo-priv demo-root --ignore-not-found --wait=false >/dev/null 2>&1; kubectl -n $NS delete deploy demo-unsigned --ignore-not-found --wait=false >/dev/null 2>&1' EXIT
printf 'FROM %s/busybox:1.37\nLABEL lab.demo=unsigned\n' "$HOST_REG" > "$tmp/Dockerfile"
docker build -q -t $HOST_REG/lab/unsigned:demo "$tmp" >/dev/null || { echo "build of the unsigned image failed" >&2; exit 2; }
out=$(docker push $HOST_REG/lab/unsigned:demo) || { echo "push failed" >&2; exit 2; }
ud=$(echo "$out" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -n1)
[ -n "$ud" ] || { echo "no digest for the unsigned image" >&2; exit 2; }
unsigned=$REG/lab/unsigned@$ud
echo "signed:   $signed"; echo "unsigned: $unsigned"; echo

fail=0
# check <name> <want: denied|admitted> <message fragment> <exit> <output>
check() {
  local name=$1 want=$2 frag=$3 rc=$4 outp=$5 got=admitted
  [ "$rc" -eq 0 ] || got=denied
  if [ "$got" = "$want" ] && { [ "$want" = admitted ] || grep -qF -- "$frag" <<<"$outp"; }; then
    echo "ok   $name: $got"
  else
    echo "FAIL $name: want $want${frag:+ with \"$frag\"}, got $got"; fail=1
  fi
  [ "$got" = denied ] && echo "       $(tr '\n' ' ' <<<"$outp" | cut -c1-260)"
}
# Hardened pod JSON so only the intended rule can fire.
sec='"securityContext":{"runAsNonRoot":true,"runAsUser":65532,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}'
res='"resources":{"limits":{"cpu":"100m","memory":"64Mi"}}'
pod() { # name image securityContext-json
  printf '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"%s","namespace":"%s"},"spec":{"restartPolicy":"Never","automountServiceAccountToken":false,"containers":[{"name":"c","image":"%s","command":["sleep","60"],%s,%s}]}}' "$1" "$NS" "$2" "$3" "$res"
}

o=$(pod demo-unsigned "$unsigned" "$sec" | kubectl create -f - 2>&1); check "unsigned image, bare Pod" denied "image is not signed by the lab cosign key" $? "$o"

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
        securityContext: {runAsNonRoot: true, runAsUser: 65532, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}
        resources: {limits: {cpu: 100m, memory: 64Mi}}
YAML
); rc=$?
check "unsigned image, Deployment" denied "image is not signed by the lab cosign key" $rc "$o"
if kubectl -n $NS get deploy demo-unsigned >/dev/null 2>&1; then echo "FAIL unsigned Deployment was persisted"; fail=1; fi

# Signed image (so the signature rule passes) but privileged / root: only pod-hardening can deny.
o=$(pod demo-priv "$signed" '"securityContext":{"privileged":true,"runAsNonRoot":true,"runAsUser":65532}' | kubectl create -f - 2>&1)
check "privileged pod (signed image)" denied "privileged containers are not allowed in lab" $? "$o"
o=$(pod demo-root "$signed" '"securityContext":{"runAsUser":0}' | kubectl create -f - 2>&1)
check "root pod (signed image)" denied "containers must run as non-root" $? "$o"

o=$(pod demo-signed "$signed" "$sec" | kubectl create -f - 2>&1); check "signed v1, hardened pod" admitted "" $? "$o"

[ "$fail" -eq 0 ] && echo && echo "demo-admission ok" || { echo; echo "demo-admission FAIL" >&2; }
exit $fail
