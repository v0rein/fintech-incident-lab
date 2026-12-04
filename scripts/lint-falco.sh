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

# True if the rule block (its "- rule:" line up to the next top-level "- " item) has an `enabled: false` key.
# Per-rule on purpose: other items (macros, a future disabled non-lab rule) may legitimately say it. Tolerates
# spacing, case and quotes: `enabled:false`, `enabled : false`, `enabled: False`, `enabled: "false"`, `'false'`.
# POSIX awk has no \s, so [ \t]. A flow-style rule (`- {rule: ..., enabled: false}`) is not matched; the
# required-name check above already insists on the block form `- rule: NAME`.
rule_disabled() { # $1 rule name, $2 file
  awk -v n="- rule: $1" '
    $0 == n { inb = 1; next }
    /^- /   { inb = 0 }
    inb && /^[ \t]*enabled[ \t]*:[ \t]*["\047]?[Ff][Aa][Ll][Ss][Ee]/ { bad = 1 }
    END { exit !bad }' "$2"
}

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
    if rule_disabled "$r" "$f"; then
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
  # Every spelling of a disabled lab rule must fail, and the unmodified file must pass the same check.
  for v in 'enabled: false' 'enabled:false' 'enabled : false' 'enabled: False' 'enabled: "false"' "enabled: 'false'"; do
    for r in "${required[@]}"; do
      awk -v n="- rule: $r" -v ins="  $v" '{print} $0 == n {print ins}' "$root/falco/rules.yaml" > "$tmp/dis.yaml"
      rule_disabled "$r" "$tmp/dis.yaml" || { echo "selftest FAIL: '$v' on '$r' not detected" >&2; exit 1; }
      for o in "${required[@]}"; do
        [ "$o" = "$r" ] || ! rule_disabled "$o" "$tmp/dis.yaml" || { echo "selftest FAIL: '$v' on '$r' blamed '$o'" >&2; exit 1; }
      done
    done
    echo "selftest ok: disabled via '$v' detected on each lab rule"
  done
  for r in "${required[@]}"; do
    ! rule_disabled "$r" "$root/falco/rules.yaml" || { echo "selftest FAIL: real rules.yaml reads as disabled ($r)" >&2; exit 1; }
  done
  echo "selftest ok: unmodified rules.yaml has no disabled lab rule"
  exit 0
fi
lint "${1:-$root/falco/rules.yaml}"
