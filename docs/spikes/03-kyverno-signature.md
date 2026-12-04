# Spike 03: Kyverno signature verification (offline trust root, HTTP registry)

Date: 2026-12-04. Question: can Kyverno verify a cosign signature on an image in the local plain-HTTP registry, using a static key, with no internet service in the loop?

## Result

**Yes, with `ImageValidatingPolicy`, a static public key, and one Kyverno setting for the HTTP registry.** A pod from the signed digest was admitted; a pod from an unsigned image in the same registry was denied with the policy message. Verification never leaves the cluster: no Fulcio, no Rekor, no TUF.

- **Policy kind: `ImageValidatingPolicy`** (`policies.kyverno.io/v1`). The installed Kyverno (v1.20.0) ships it and marks the legacy `ClusterPolicy` as deprecated, so the new kind is used. `ClusterPolicy` `verifyImages` was not tried.
- **Trust root: a static cosign key.** Public key in `policies/cosign.pub` (committed). Private key and its password live in `.keys/` (gitignored, never committed). The policy embeds the public key inline (`attestors[].cosign.key.data`) and sets `ctlog.insecureIgnoreTlog: true` and `insecureIgnoreSCT: true`, because the signatures carry no transparency-log entry (`cosign sign --tlog-upload=false`). The offline trade-offs, stated plainly: no log means no public proof of *when* something was signed, so a leaked key can sign a backdated image and nothing contradicts it; there is no revocation path (rotation is "replace the key and re-sign"); and the signature proves only "whoever holds this key", not which build produced the image. `secure-batch-pipeline` has the opposite trade-off (keyless, GitHub OIDC identity, Rekor) and that contrast is worth stating in the README.
- **HTTP-registry setting:** Helm value `features.registryClient.allowInsecure: true`, which becomes the admission controller arg `--allowInsecureRegistry=true`. Set in `kyverno/values.yaml`. **It is controller-wide, not scoped to one registry**: Kyverno's registry client falls back to plain HTTP for any registry it talks to (only the HTTP fallback was tested here; the flag's name suggests it also skips TLS verification, which was not exercised). The lab limits the blast radius only by the policy's `matchImageReferences` glob (`kind-registry:5000/*`), so no other registry's images are verified or fetched by this policy. Acceptable for a local lab; not something to copy to a real cluster.
- Chart `kyverno/kyverno` **3.10.0**, app **v1.20.0** (same version as the `kyverno` CLI pinned in `tools.env`). Pinned in the install command and the header of `kyverno/values.yaml`.

## Evidence

Control run, same signed digest, only the flag changed:

| `--allowInsecureRegistry` | Result for the signed digest |
|---|---|
| `false` | denied: `Policy spike-verify-signature error: failed to evaluate policy: failed to get imagedata: Get "https://kind-registry:5000/v2/": http: server gave HTTP response to HTTPS client` |
| `true` | admitted |

This shows the flag is what makes the HTTP registry work. Verification was not weakened to get there: the unsigned image is still denied with the flag on.

Final run (after restoring `allowInsecure=true`; `S` and `U` are the digests below):

```
$ kubectl -n sigtest run final-signed --image=kind-registry:5000/lab/spike@sha256:45251a9f...97cc9 --restart=Never
pod/final-signed created
exit 0

$ kubectl -n sigtest run final-unsigned --image=kind-registry:5000/lab/spike@sha256:93b4d804...2d98 --restart=Never
Error from server: admission webhook "ivpol.validate.kyverno.svc-fail" denied the request: Policy spike-verify-signature failed: image is not signed by the lab cosign key; verification details: image "kind-registry:5000/lab/spike@sha256:93b4d8046080f208667541b6eb65c2933828dc5f185b99a37731f7c8a6062d98", attestor "labkey": failed to verify cosign signatures: no signatures found
exit 1
```

`final-signed` reached `Running`. An image from outside `kind-registry:5000/*` (`busybox:1.37`, `--dry-run=server`) in the same namespace was accepted, so the glob scoping works. Tag references (`:signed`, `:unsigned`) are resolved to digests by Kyverno before verification (denial text showed `...spike:unsigned@sha256:...`); the lab still pins by digest.

Full digests: signed `sha256:45251a9fbbe26f1985e644472b936745bd87bdfc3f3fe591960aafded8097cc9`, unsigned `sha256:93b4d8046080f208667541b6eb65c2933828dc5f185b99a37731f7c8a6062d98` (both `localhost:5001/lab/spike`, built `FROM busybox:1.37` with one label differing).

## Review Focus 2: system namespaces

After install and with the policy active, `kubectl get pods -A` showed every pod `Running` (kube-system 8, falco 2, local-path-storage 1, kyverno admission controller) except `kyverno-migrate-resources-*`, which is a Helm post-upgrade Job and shows `Completed`. The spike policy was scoped by `namespaceSelector` to `sigtest`, so this checks that Kyverno itself did not disturb the cluster, not that the Task 7 exclusions work. Task 7 must repeat the check with its real policies. The control test ran two more `helm upgrade`s (flag off, then on); the admission controller restarted each time and the cluster stayed healthy.

**What the chart already excludes, and what it does not** (read live from `cm/kyverno`, 2026-12-04). `resourceFilters` skips every resource in `kyverno`, `kube-system`, `kube-public` and `kube-node-lease`, plus `Event`, `Node`, `ReplicaSet` and the review/binding kinds; `excludeGroups` is only `system:nodes`. **`falco` and `monitoring` are NOT excluded** (grep for them in `resourceFilters` returns 0). Falco runs privileged with host mounts by design, so Task 7's pod-hardening policy must exclude `falco` (and `monitoring`) in the policy itself, or installing the policy will block Falco from restarting and silently kill detection. The `ReplicaSet` filter also means a hardening policy must match Pods (or Deployments) rather than relying on the ReplicaSet path.

Admission controller resources come from chart defaults: request 128Mi / 100m CPU, limit 384Mi. Observed use 55 to 68 MB, so no OOM risk on the 7.6 GiB VM.

## Lean install

`kyverno/values.yaml` disables or reduces:

- `backgroundController`, `cleanupController`, `reportsController`: `enabled: false`. Admission-time verification and validation need only the admission controller. Background scans, cleanup policies, and report aggregation are not used.
- `features.admissionReports`, `aggregateReports`, `policyReports`, `validatingAdmissionPolicyReports`, `backgroundScan`: disabled (they feed or depend on the controllers above).
- `admissionController.replicas: 1` (the chart warns this is not HA; fine for a lab).

Effect: only `kyverno-admission-controller` runs, plus the short-lived migrate Job. Consequence: no PolicyReports. Task 7's "did the policy catch it" proof is the admission response, not a report. The ImageValidatingPolicy was created with `evaluation.background.enabled: false` to match.

## Memory

`docker stats --no-stream`, settled (about 90 s after cleanup, 3 samples 10 s apart): `incident-lab-control-plane` **1.665 to 1.669 GiB**, `kind-registry` 15 MiB. Cluster total about **1.68 GiB of 7.62 GiB (22 %)**. During the test, with the helm upgrades and extra pods, the node peaked at 1.87 GiB.

Per container (`crictl stats` in the node): `kyverno` (admission controller) **55 to 68 MB**; `kube-apiserver` **645 MB**; `etcd` 160 MB; `falco` 134 MB.

The node grew from about 957 MiB (spike 02, Falco only) to about 1.67 GiB. I did not take a before-Kyverno sample in this session, so the 700 MiB delta is a comparison against spike 02's number, not a clean A/B. The Kyverno process itself is small; `crictl stats` shows kube-apiserver at 645 MB and etcd at 160 MB, and the chart adds about 20 CRDs; I did not measure how much of the growth each accounts for. Page cache also counts (node cgroup: anon 1.15 GiB, file 1.21 GiB). Well under the 6.5 GiB stop line.

## What `kyverno test` can and cannot cover

Not run in this spike. Expected from the design, **Task 7 must confirm both of these in its Step 1 before writing the policies**:

- **Cannot**: signature verification. `verifyImageSignatures` needs a registry to fetch the signature artifact from, so a signed/unsigned decision is proven live (above), not offline.
- **Can, unconfirmed**: rules that look only at the resource, for example the Task 7 pod-hardening policy (privileged, root user, missing limits). Open questions Task 7 answers first: which policy kind the hardening rules use (legacy `ClusterPolicy` is deprecated in 1.20; `kyverno test` support for the newer `ValidatingPolicy` kind is unverified here), and whether the signature policy can at least be linted or applied offline (`kyverno apply`) so CI catches a syntax error without a cluster.
- **Task 7 consequence**: `policies/tests/` covers hardening; `make demo-admission` covers signature verification live. If `kyverno test` does not support the chosen kind, fall back to the kind it does support and say so, rather than dropping the offline test.

## Reproduce

```bash
make cluster
export KUBECONFIG=$PWD/.kube/config PATH=$PWD/.bin:$PATH

# 1. keypair (password in a gitignored file, never echoed)
mkdir -p .keys && chmod 700 .keys
openssl rand -hex 24 > .keys/cosign.password
COSIGN_PASSWORD="$(cat .keys/cosign.password)" cosign generate-key-pair --output-key-prefix .keys/cosign
cp .keys/cosign.pub policies/cosign.pub

# 2. push two images (see spike 01 for busybox), sign ONE by digest
docker build -t localhost:5001/lab/spike:signed -f Dockerfile.signed .     # FROM localhost:5001/busybox:1.37, one differing LABEL
docker build -t localhost:5001/lab/spike:unsigned -f Dockerfile.unsigned .
docker push localhost:5001/lab/spike:signed; docker push localhost:5001/lab/spike:unsigned
D=sha256:...   # digest printed by the push of :signed
COSIGN_PASSWORD="$(cat .keys/cosign.password)" cosign sign --yes --key .keys/cosign.key \
  --new-bundle-format=false --use-signing-config=false --tlog-upload=false localhost:5001/lab/spike@$D
cosign verify --key policies/cosign.pub --insecure-ignore-tlog=true localhost:5001/lab/spike@$D

# 3. Kyverno
helm repo add kyverno https://kyverno.github.io/kyverno/ && helm repo update
helm upgrade --install kyverno kyverno/kyverno --version 3.10.0 -n kyverno --create-namespace -f kyverno/values.yaml --wait --timeout 5m

# 4. policy, then pods (pods use the in-cluster registry name)
kubectl create ns sigtest
kubectl apply -f - <<'YAML'
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata: {name: spike-verify-signature}
spec:
  validationActions: [Deny]
  failurePolicy: Fail
  evaluation: {background: {enabled: false}}
  matchConstraints:
    namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: sigtest}}
    resourceRules:
    - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods]}
  matchImageReferences:
  - glob: "kind-registry:5000/*"
  attestors:
  - name: labkey
    cosign:
      key:
        data: |
          <contents of policies/cosign.pub, indented>
      ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}
  validations:
  - expression: >-
      images.containers.map(image, verifyImageSignatures(image, [attestors.labkey])).all(e, e > 0)
    message: "image is not signed by the lab cosign key"
YAML
kubectl -n sigtest run signed --image=kind-registry:5000/lab/spike@$D --restart=Never
kubectl -n sigtest run unsigned --image=kind-registry:5000/lab/spike@<unsigned digest> --restart=Never   # denied
```

Only `policies/cosign.pub`, `kyverno/values.yaml` and this note are committed. `.keys/` stays local.

## Surprising

- **cosign 3.x signs in the new bundle format by default, and Kyverno 1.20 could not read it from the HTTP registry.** The first signature (made with `--use-signing-config=false --tlog-upload=false` but the default bundle format) was stored as an OCI referrer with a sigstore bundle. Kyverno logged `skipping referrer: cannot fetch referrer manifest ... Get "https://kind-registry:5000/v2/": http: server gave HTTP response to HTTPS client` and then `no signatures found`, even with `allowInsecureRegistry=true`: the referrer fetch path ignores that flag. Re-signing with `--new-bundle-format=false` (classic `sha256-<digest>.sig` tag) worked immediately. **Task 7's `make sign` must pass `--new-bundle-format=false`**, or the signature will be invisible to Kyverno. The flag is marked deprecated in cosign 3.1.6, so this may stop working in a later cosign; re-check on upgrade.
- `cosign sign --tlog-upload=false` alone fails: `--tlog-upload=false is not supported with --signing-config`. Add `--use-signing-config=false` (deprecated too) for an offline sign.
- The CEL attestor name cannot contain a hyphen. `attestors.lab-key` parses as `attestors.lab - key`, so the policy was rejected at apply time (`undeclared reference to 'key'`). The name is `labkey`.
- Kyverno 1.20.0 chart installs about 20 CRDs including every legacy and new policy kind, and prints deprecation warnings for each legacy kind on every `kubectl` call that lists them. Harmless.
- The `kyverno-migrate-resources` Job reappears on every `helm upgrade` and stays `Completed`; `helm --wait` is fine with it.
- Denial happens at the `Pod` create call, so `kubectl run` fails synchronously. **Deployment re-check by the orchestrator (2026-12-04):** `kubectl create deployment` with the unsigned digest is **also denied at create time** (exit 1, the Deployment is never persisted: `deployments.apps "d-unsigned" not found` afterwards), so the policy's autogen rules do cover the workload kinds. The policy status showed autogen configs for Deployment, ReplicaSet, StatefulSet, DaemonSet, Job and CronJob, and the policy auto-adds mutate-digest (`mutateDigest: true`). Task 7 still asserts both shapes, because the real API runs as a Deployment.
- **A directory-mode gitleaks scan of the repo reports 3 private keys**, all in gitignored, untracked files: `.keys/cosign.key` (2 hits) and `.kube/config` (the cluster client key). The git-history scan, which is what CI runs, is clean. Confirmed with `git check-ignore` and `git ls-files`. Do not "fix" this by deleting the keys; the lab needs them.
- The private-key password file lives in `.keys/cosign.password` so `make sign` can run non-interactively. It sits next to the key it protects, so it adds nothing against someone with filesystem access; it only keeps the password out of shell history and git.

## Cleanup state

The test namespace `sigtest` and the `spike-verify-signature` policy were deleted. Kyverno stays installed (release `kyverno`, namespace `kyverno`) for the next task. `lab/spike` images and the signature stay in the local registry until `make cluster-down`.
