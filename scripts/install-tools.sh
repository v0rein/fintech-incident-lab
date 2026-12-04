#!/usr/bin/env bash
# Download pinned tools into .bin/, aborting on any sha256 mismatch.
# TOOLS_ENV and BIN can be overridden (used to tamper-test the check).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
TOOLS_ENV=${TOOLS_ENV:-$root/tools.env}
BIN=${BIN:-$root/.bin}
# shellcheck disable=SC1090
. "$TOOLS_ENV"
mkdir -p "$BIN"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# fetch <name> <url> <sha256>: downloads to $tmp/<name>, verifies, never leaves unverified bytes in $BIN.
fetch() {
  curl -fsSL --retry 3 -o "$tmp/$1" "$2"
  got=$(sha256sum "$tmp/$1" | cut -d' ' -f1)
  if [ "$got" != "$3" ]; then
    echo "sha256 MISMATCH for $1: expected $3, got $got" >&2
    exit 1
  fi
}
# extract <name> <member>: unpack a verified tarball, install member as .bin/<name>
extract() {
  mkdir -p "$tmp/x-$1"
  tar -xzf "$tmp/$1" -C "$tmp/x-$1"
  install -m 0755 "$tmp/x-$1/$2" "$BIN/$1"
}

fetch kind "$KIND_URL" "$KIND_SHA256";       install -m 0755 "$tmp/kind" "$BIN/kind"
fetch kubectl "$KUBECTL_URL" "$KUBECTL_SHA256"; install -m 0755 "$tmp/kubectl" "$BIN/kubectl"
fetch cosign "$COSIGN_URL" "$COSIGN_SHA256"; install -m 0755 "$tmp/cosign" "$BIN/cosign"
fetch helm "$HELM_URL" "$HELM_SHA256";       extract helm linux-amd64/helm
fetch kyverno "$KYVERNO_URL" "$KYVERNO_SHA256"; extract kyverno kyverno
echo "tools installed in $BIN"
