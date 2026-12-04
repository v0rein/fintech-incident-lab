#!/usr/bin/env bash
# Preflight. Exit 0 only if every check passes; memory below 7 GB is a warning, not a failure.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$root/.bin}
# shellcheck disable=SC1091
. "$root/tools.env"
fail=0
ok()   { echo "OK    $*"; }
bad()  { echo "FAIL  $*"; fail=1; }
warn() { echo "WARN  $*"; }

if grep -qi microsoft /proc/version 2>/dev/null; then ok "running inside WSL"; else bad "not running inside WSL"; fi

if command -v make >/dev/null; then ok "make present"; else bad "make missing"; fi

# The Docker Desktop shim prints 0 and exits 0 when WSL integration is off, so require a real number.
if mem=$(docker info --format '{{.MemTotal}}' 2>/dev/null) && [ "${mem:-0}" -gt 0 ] 2>/dev/null; then
  gb=$(awk -v b="$mem" 'BEGIN{printf "%.1f", b/1073741824}')
  ok "docker reachable, VM memory ${gb} GB"
  awk -v b="$mem" 'BEGIN{exit !(b < 7*1073741824)}' && warn "Docker memory below 7 GB; later phases may not fit"
else
  bad "docker not reachable from WSL (enable Docker Desktop WSL integration for this distro)"
fi

if [ -e /sys/kernel/btf/vmlinux ]; then ok "/sys/kernel/btf/vmlinux exists"; else bad "/sys/kernel/btf/vmlinux missing (Falco modern_ebpf needs it)"; fi

# tool <name> <expected-version> <version command...>
# Exact token match: v0.33.0 must not pass for v0.33.0-rc1 or v0.33.01, and an empty pin must fail.
tool() {
  name=$1; want=$2; shift 2
  if [ -z "$want" ]; then bad "$name has no pinned version in tools.env"; return; fi
  if [ ! -x "$BIN/$name" ]; then bad "$name missing in $BIN (run make tools)"; return; fi
  if "$@" 2>&1 | grep -qE -- "(^|[^A-Za-z0-9._-])$(printf '%s' "$want" | sed 's/[.]/\\./g')([^A-Za-z0-9._-]|$)"; then ok "$name $want"; else bad "$name is not $want"; fi
}
tool kind    "$KIND_VERSION"    "$BIN/kind" version
tool kubectl "$KUBECTL_VERSION" "$BIN/kubectl" version --client
tool helm    "$HELM_VERSION"    "$BIN/helm" version --short
tool cosign  "$COSIGN_VERSION"  "$BIN/cosign" version
tool kyverno "$KYVERNO_VERSION" "$BIN/kyverno" version

[ "$fail" -eq 0 ] && echo "doctor ok" || echo "doctor FAILED"
exit "$fail"
