# Spike 02: Falco on kind (Docker Desktop / WSL2)

Date: 2026-12-04. Question: which Falco driver works here, and do events carry `k8s.pod.name` and `container.name`?

## Result

**`modern_ebpf` works on the first try. No kmod, no host-side Falco.** Events carry `k8s.pod.name`, `k8s.ns.name`, `container.name`, `container.id` and image repository/tag. `kmod` was not tried (not needed).

- Chart: `falcosecurity/falco` **9.2.2**, Falco **0.45.2**; sub-chart `falcosidekick` 0.14.3 (app 2.35.1). Pinned in the install command and in the header of `falco/values.yaml` (not in `tools.env`: it holds binaries, not charts).
- Kernel: `6.18.33.2-microsoft-standard-WSL2` with BTF. Falco log: `Opening 'syscall' source with modern BPF probe.`
- Rules: Falco pulled `falco-rules:5` and plugin `container:0.7.6` from ghcr.io through `falcoctl` (cosign signatures verified by falcoctl).
- Detection: "Terminal shell in container" fired for `kubectl exec -it`; event timestamp was about 0.4 s after the exec started (includes kubectl startup), and the payload was in the Falcosidekick log within 2 s. Well inside the 10 s target.
- Falcosidekick receives the event over HTTP and, with `debug: true`, prints the full JSON payload to stdout. The Falco container itself also logs the event as JSON on stdout.

## Pods and memory

```
NAME                                   READY   STATUS    RESTARTS   AGE
falco-525w9                            2/2     Running   0          5m6s
falco-falcosidekick-65996b9679-987bj   1/1     Running   0          5m6s
```

`docker stats --no-stream` (node container, includes everything in it):

| State | `incident-lab-control-plane` | `kind-registry` |
|---|---|---|
| Before Falco (cluster 98 s old, not fully settled) | 601 MiB | 4.7 MiB |
| Falco installed, 3 samples 10 s apart | 955 to 959 MiB | 12.4 to 12.6 MiB |

Falco adds about **350 MiB** (some of it is image cache and page cache in the node). Cluster total about **970 MiB of 7.62 GiB** (about 13 %). Per container (`crictl stats` in the node): `falco` 134 MB, `falcoctl-artifact-follow` 21 MB, `falcosidekick` 13 MB.

## Reproduce

```bash
make cluster
export KUBECONFIG=$PWD/.kube/config PATH=$PWD/.bin:$PATH
helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace -f falco/values.yaml
kubectl -n falco rollout status ds/falco

# throwaway pod from the local registry (see spike 01 for pushing busybox)
kubectl create ns spike
kubectl -n spike run victim --image=kind-registry:5000/busybox:1.37 --restart=Never -- sleep 3600
kubectl -n spike wait --for=condition=Ready pod/victim --timeout=60s

# the exec MUST have a TTY (-it); from a script, wrap it in `script`:
printf 'id\ncat /etc/shadow\nexit\n' | script -qec "kubectl -n spike exec -it victim -- sh" /dev/null

kubectl -n falco logs deploy/falco-falcosidekick | grep "Terminal shell"
kubectl -n falco logs ds/falco -c falco | grep "Terminal shell"
```

`falco/values.yaml` (draft; Task 9 owns the final values and rules): `driver.kind=modern_ebpf`, `tty: true`, `falcosidekick.enabled=true`, `falcosidekick.config.debug=true`, `falcosidekick.replicaCount=1`.

## Sample event (as received by Falcosidekick, unredacted)

```json
{
  "uuid": "98104aaf-0f90-4565-9378-427949c4df79",
  "output": "07:05:43.077075265: Notice A shell was spawned in a container with an attached terminal | evt_type=execve user=root user_uid=0 user_loginuid=-1 process=sh proc_exepath=/bin/sh parent=containerd-shim command=sh terminal=34816 exe_flags=EXE_WRITABLE|EXE_LOWER_LAYER container_id=476a2c0721d8 container_name=victim container_image_repository=kind-registry:5000/busybox container_image_tag=1.37 k8s_pod_name=victim k8s_ns_name=spike",
  "priority": "Notice",
  "rule": "Terminal shell in container",
  "time": "2026-12-04T07:05:43.077075265Z",
  "output_fields": {
    "container.id": "476a2c0721d8",
    "container.image.repository": "kind-registry:5000/busybox",
    "container.image.tag": "1.37",
    "container.name": "victim",
    "evt.arg.flags": "EXE_WRITABLE|EXE_LOWER_LAYER",
    "evt.time": 1796367943077075265,
    "evt.type": "execve",
    "k8s.ns.name": "spike",
    "k8s.pod.name": "victim",
    "proc.cmdline": "sh",
    "proc.exepath": "/bin/sh",
    "proc.name": "sh",
    "proc.pname": "containerd-shim",
    "proc.tty": 34816,
    "user.loginuid": -1,
    "user.name": "root",
    "user.uid": 0
  },
  "source": "syscall",
  "tags": ["", "T1059", "container", "maturity_stable", "mitre_execution", "shell"],
  "hostname": "incident-lab-control-plane"
}
```

The same exec also fired "Read sensitive file untrusted" (Warning) for `cat /etc/shadow`, with the same pod and container fields.

## Surprising

- **`kubectl exec` without `-t` produced no event.** The stock rule needs `proc.tty != 0`. A non-interactive `kubectl exec pod -- sh -c ...` is invisible to "Terminal shell in container". Task 9's rule for the attack (and Task 11's script) must either use a TTY or a custom rule that does not require one (for example any shell spawned in the `api` container).
- The Falcosidekick log line says `Enabled Outputs: []`: no output is configured, so it only logs the payload in debug mode. There is no dedicated "stdout output" switch in the sidekick chart that I found; `debug: true` is what prints events. Task 9 adds the Telegram output.
- The chart default is 2 sidekick replicas; with 2 replicas the event lands in the log of only one of them. `replicaCount: 1` makes the log predictable.
- Pods have no general outbound internet (spike 01), yet `falcoctl` in the Falco pod reached ghcr.io and pulled rules and the plugin. The 1.1.1.1:80 timeout in spike 01 is therefore not proof that all egress is blocked. The `falcoctl-artifact-follow` sidecar keeps polling ghcr.io. Task 10's default-deny egress for the `falco` namespace is not planned, but if added it must allow this or rules must be shipped from a ConfigMap.
- Falco runs privileged with host mounts (chart default for modern eBPF); Task 7's hardening policy must exclude the `falco` namespace (already in the plan).
- The `libpman: disabled BPF iterators (not running in the root PID namespace ...)` line is a warning, harmless here.
- `make cluster-down` loses everything, including Falco; the install is a single `helm upgrade --install`.
