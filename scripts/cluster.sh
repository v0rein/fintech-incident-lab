#!/usr/bin/env bash
# make cluster / make cluster-down. Idempotent: a second `up` changes nothing.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
NAME=incident-lab
REG=kind-registry
# Digest of registry:2 (checked 2026-12-04).
REG_IMAGE=registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373
# Always the repo's own kubeconfig: never write a kind context into the user's.
export KUBECONFIG=$root/.kube/config

up() {
  mkdir -p "$(dirname "$KUBECONFIG")"
  if [ "$(docker inspect -f '{{.State.Running}}' "$REG" 2>/dev/null || true)" != true ]; then
    # -v: registry:2 declares an anonymous volume, so a plain rm leaks it on every recreate.
    docker rm -fv "$REG" >/dev/null 2>&1 || true
    docker run -d --restart=always -p 127.0.0.1:5001:5000 --network bridge --name "$REG" "$REG_IMAGE" >/dev/null
  fi
  if kind get clusters | grep -qx "$NAME"; then
    kind export kubeconfig --name "$NAME"
  else
    kind create cluster --config "$root/deploy/kind.yaml" --wait 120s
  fi
  [ "$(docker inspect -f '{{json .NetworkSettings.Networks.kind}}' "$REG")" = null ] && docker network connect kind "$REG"
  # containerd reads hosts.toml per registry name: both names go to the plain-HTTP registry container.
  for node in $(kind get nodes --name "$NAME"); do
    for host in localhost:5001 "$REG:5000"; do
      docker exec "$node" mkdir -p "/etc/containerd/certs.d/$host"
      printf 'server = "http://%s:5000"\n[host."http://%s:5000"]\n' "$REG" "$REG" |
        docker exec -i "$node" tee "/etc/containerd/certs.d/$host/hosts.toml" >/dev/null
    done
  done
  echo "cluster $NAME up; registry localhost:5001 (in cluster: $REG:5000)"
}

down() {
  kind delete cluster --name "$NAME"
  docker rm -fv "$REG" >/dev/null 2>&1 || true
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: cluster.sh up|down" >&2; exit 2 ;;
esac
