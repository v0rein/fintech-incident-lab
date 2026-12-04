#!/usr/bin/env bash
# make lint-falco: validate a Falco rules file offline with the pinned Falco image (`falco -V`, no driver, no cluster).
#   lint-falco.sh [file]      default falco/rules.yaml
#   lint-falco.sh --selftest  an empty file and a broken file must both FAIL
# `falco -V` accepts an empty file, so the script also requires every lab rule by name: a rules file that
# silently loses a rule must fail the gate, not pass it.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
img=$(sed -n 's/^FALCO_IMAGE=//p' "$root/tools.env")
[ -n "$img" ] || { echo "FALCO_IMAGE missing in tools.env" >&2; exit 2; }

required=("Lab API unexpected process" "Lab API sensitive file read" "Lab API unexpected outbound connection")

lint() {
  local f=$1 out rc=0 r
  [ -s "$f" ] || { echo "lint FAIL: $f is missing or empty" >&2; return 1; }
  out=$(docker run --rm -v "$(cd "$(dirname "$f")" && pwd)/$(basename "$f"):/rules.yaml:ro" "$img" \
    falco -c /etc/falco/falco.yaml -V /rules.yaml 2>&1) || rc=$?
  if [ "$rc" -ne 0 ]; then printf '%s\n' "$out" | sed -n '/Invalid/,$p' >&2; echo "lint FAIL: falco rejected $f" >&2; return 1; fi
  # Warnings (deprecated fields etc.) fail too: a rule that loads "with warnings" is a rule that will rot.
  if printf '%s' "$out" | grep -q "with warnings"; then printf '%s
' "$out" | sed -n '/with warnings/,$p' >&2; echo "lint FAIL: falco warnings in $f" >&2; return 1; fi
  for r in "${required[@]}"; do
    grep -qxF -- "- rule: $r" "$f" || { echo "lint FAIL: rule '$r' missing from $f" >&2; return 1; }
    # the rule block (from its "- rule:" line to the next top-level item) must not carry `enabled: false`
    if awk -v n="- rule: $r" '$0 == n {inb=1; next} /^- / {inb=0} inb && /^[ ]+enabled:[ ]*false/ {bad=1} END {exit !bad}' "$f"; then
      echo "lint FAIL: rule '$r' is disabled (enabled: false) in $f" >&2; return 1
    fi
  done
  echo "lint ok: $f ($(grep -c '^- rule:' "$f") rules, falco validated)"
}

if [ "${1:-}" = "--selftest" ]; then
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  : > "$tmp/empty.yaml"
  printf -- '- rule: x\n  desc: d\n  condition: evt.type = execve and nosuchfield = 1\n  output: o\n  priority: INFO\n' > "$tmp/broken.yaml"
  for f in empty broken; do
    if lint "$tmp/$f.yaml" 2>/dev/null; then echo "selftest FAIL: $f file passed lint" >&2; exit 1; fi
    echo "selftest ok: $f file rejected"
  done
  exit 0
fi
lint "${1:-$root/falco/rules.yaml}"
