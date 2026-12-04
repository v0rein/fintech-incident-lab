# Spike 01: cluster and NetworkPolicy enforcement

Date: 2026-12-04. Question: does kind's default CNI enforce NetworkPolicy?

## Result

Yes. kindnet (`kindest/kindnetd:v20260820-69b56db7`, shipped with node image `kindest/node:v1.37.0`, kind v0.33.0) enforced default-deny ingress and egress plus one allow rule. No CNI switch needed. **Later tasks use the default kindnet; Calico is not installed.**

From the `client` pod (busybox `wget -T 4`), after applying the policies:

| Destination | Before policy | After policy |
|---|---|---|
| `server:80` (the allow rule) | answered | answered (`ok`) |
| `server:81` (same pod, other port) | answered | timed out |
| `other:80` (other pod, same namespace) | answered | timed out |
| `10.96.0.1:443` (API service) | not tested | timed out |

Timeouts were `wget: download timed out` after 4 s, not connection refused.

## Idle baseline

`docker stats --no-stream`, one control-plane node, kube-system only, 3 samples 10 s apart after about 2 minutes idle:

- `incident-lab-control-plane`: 642 to 646 MiB (CPU 9 to 12 %)
- `kind-registry`: about 11 MiB
- Docker Desktop VM total: 7.62 GiB, so about 8.6 % in use at idle. No `.wslconfig` change needed so far.

## Reproduce

```bash
make cluster            # kind + registry; run twice, second run changes nothing
make cluster-down       # removes both
```

Registry: `localhost:5001` from the host, `kind-registry:5000` from the cluster. Both names are mapped to the plain-HTTP registry container through `/etc/containerd/certs.d/<host>/hosts.toml` on the node (written by `scripts/cluster.sh`). Pods pulled `kind-registry:5000/busybox:1.37` successfully.

Test manifests (namespace `nptest`; pods `server` serving on :80 and :81, `other` on :80, `client` sleeping; all busybox from the local registry):

```bash
docker tag busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec localhost:5001/busybox:1.37
docker push localhost:5001/busybox:1.37
```

```yaml
apiVersion: v1
kind: Namespace
metadata: {name: nptest}
---
apiVersion: v1
kind: Pod
metadata: {name: server, namespace: nptest, labels: {app: server}}
spec:
  containers:
  - name: s
    image: kind-registry:5000/busybox:1.37
    command: ["sh","-c","mkdir -p /w; echo ok > /w/index.html; httpd -p 81 -h /w; exec httpd -f -p 80 -h /w"]
---
apiVersion: v1
kind: Pod
metadata: {name: other, namespace: nptest, labels: {app: other}}
spec:
  containers:
  - name: s
    image: kind-registry:5000/busybox:1.37
    command: ["sh","-c","mkdir -p /w; echo ok > /w/index.html; exec httpd -f -p 80 -h /w"]
---
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: nptest, labels: {app: client}}
spec:
  containers:
  - name: c
    image: kind-registry:5000/busybox:1.37
    command: ["sleep","3600"]
```

Policies (default-deny both directions, then one allow rule written on both ends: client egress and server ingress):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: nptest}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-client-to-server, namespace: nptest}
spec:
  podSelector: {matchLabels: {app: client}}
  policyTypes: [Egress]
  egress:
  - to: [{podSelector: {matchLabels: {app: server}}}]
    ports: [{protocol: TCP, port: 80}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-server-from-client, namespace: nptest}
spec:
  podSelector: {matchLabels: {app: server}}
  policyTypes: [Ingress]
  ingress:
  - from: [{podSelector: {matchLabels: {app: client}}}]
    ports: [{protocol: TCP, port: 80}]
```

Probe from client: `kubectl -n nptest exec client -- wget -q -T 4 -O- http://<ip>:<port>`.

## Follow-up checks (after review, same day)

Run by the orchestrator in a fresh namespace, busybox `nslookup -timeout=3 kubernetes.default.svc.cluster.local`:

| Policy state | Result |
|---|---|
| none | `Address: 10.96.0.1` |
| default-deny Ingress+Egress | `connection timed out; no servers could be reached` |
| default-deny + allow egress to `kube-system` pods `k8s-app=kube-dns` on UDP/TCP 53 | `Address: 10.96.0.1` |

The DNS allow that later tasks copy (Task 10):

```yaml
egress:
- to:
  - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
    podSelector: {matchLabels: {k8s-app: kube-dns}}
  ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
```

Registry reachable from inside a pod, not only through containerd: `wget -O- http://kind-registry:5000/v2/` from a pod printed `{}`. Kyverno (Task 4) dials the registry from its own pod, so this is the path that matters there.

Reproduce order for the main test: `make cluster`; push busybox (above); apply namespace and pods; `kubectl -n nptest get pod -o wide` for the IPs; probe each destination; apply the three policies; probe again. Memory: `docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'`. The probe results in the table were typed from terminal output, not saved to files. Re-push images after every `make cluster-down`, since the registry and its volume are removed.

## Surprising

- Default-deny egress also blocks DNS (port 53 to CoreDNS). Later policies that need name resolution must allow it explicitly. Not exercised here: probes used pod IPs.
- **Corrected 2026-12-04 (spike 02):** during this spike, `1.1.1.1:80` timed out even before any policy, and the first reading was "no outbound internet from pods". A re-check on a fresh cluster from a plain busybox pod with no NetworkPolicy found `1.1.1.1:80`, `ghcr.io:443` and `github.com:443` all reachable, and Falco's `falcoctl` pulled from ghcr.io. Pods do have outbound internet; the earlier timeout was transient or specific to that moment, not a property of the setup. In-cluster destinations are still the cleaner deny proof.
- `make cluster-down` also removes the registry, so pushed images are lost. Re-push after recreating.
- `docker push` of the `busybox` image printed "Not all multiplatform-content is present"; the pushed single-platform digest differs from the upstream index digest (`sha256:66a6306d...`). Pin by the digest of what is in the local registry, not the upstream one.
- kind 0.33 default image pin is `kindest/node:v1.37.0@sha256:a1ed56cf...`; `deploy/kind.yaml` pins it by digest.
