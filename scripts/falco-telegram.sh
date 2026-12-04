#!/usr/bin/env bash
# Prints a Falcosidekick Telegram values block on stdout iff .env has BOTH TELEGRAM_TOKEN and TELEGRAM_CHAT_ID;
# prints nothing otherwise (missing .env included). Never prints the values to anywhere but stdout, and the Makefile
# sends stdout into a mode-600 temp file. Accepts `KEY=v`, `export KEY=v`, `KEY="v"`, `KEY='v'`; values may contain `:`.
# Emitted as YAML double-quoted scalars with \ and " escaped, so no value can break the YAML.
# Usage: falco-telegram.sh [envfile]  (default: .env at the repo root). `--selftest` checks the parser on fixtures (fake values).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)

get() { # $1 key, $2 file
  sed -n "s/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}$1=//p" "$2" 2>/dev/null | tail -n1 | tr -d '\r' \
    | sed -e 's/^"\(.*\)"[[:space:]]*$/\1/' -e "s/^'\(.*\)'[[:space:]]*\$/\1/"
}
esc() { sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

emit() { # $1 env file
  local tok chat
  [ -f "$1" ] || return 0   # no .env is normal (alerts go to logs only); under set -e the sed below would abort with 2
  tok=$(get TELEGRAM_TOKEN "$1"); chat=$(get TELEGRAM_CHAT_ID "$1")
  [ -n "$tok" ] && [ -n "$chat" ] || return 0
  printf 'falcosidekick:\n  config:\n    telegram:\n      token: "%s"\n      chatid: "%s"\n      minimumpriority: warning\n' \
    "$(printf %s "$tok" | esc)" "$(printf %s "$chat" | esc)"
}

if [ "${1:-}" = "--selftest" ]; then
  t=$(mktemp); trap 'rm -f "$t"' EXIT
  chk() { # $1 label, $2 want token (or EMPTY)
    got=$(emit "$t" | sed -n 's/^      token: "\(.*\)"$/\1/p'); [ "$got" = "$2" ] || [ -z "$got" -a "$2" = EMPTY ] \
      || { echo "selftest FAIL: $1 (got '$got')" >&2; exit 1; }
    echo "selftest ok: $1"
  }
  printf 'TELEGRAM_TOKEN=111:aaa\nTELEGRAM_CHAT_ID=-100\n' > "$t";                    chk plain 111:aaa
  printf 'TELEGRAM_TOKEN="111:aaa"\nTELEGRAM_CHAT_ID="-100"\n' > "$t";                chk dquoted 111:aaa
  printf "TELEGRAM_TOKEN='111:aaa'\nTELEGRAM_CHAT_ID='-100'\n" > "$t";                chk squoted 111:aaa
  printf 'export TELEGRAM_TOKEN=111:aaa\nexport TELEGRAM_CHAT_ID=-100\r\n' > "$t";     chk export+CRLF 111:aaa
  printf 'TELEGRAM_TOKEN=a"b\\c\nTELEGRAM_CHAT_ID=1\n' > "$t";                        chk 'escaping' 'a\"b\\c'
  printf 'TELEGRAM_TOKEN=111:aaa\n' > "$t";                                            chk 'chat id missing' EMPTY
  : > "$t";                                                                            chk 'empty .env' EMPTY
  rm -f "$t"; chk 'no .env' EMPTY
  # Real entry path in a child bash: `$(emit ..)` above masks errexit, which hid the missing-file abort once.
  rc=0; out=$(bash "$0" "$t.nonexistent" 2>&1) || rc=$?
  { [ "$rc" -eq 0 ] && [ -z "$out" ]; } || { echo "selftest FAIL: entry path, missing file: rc=$rc out='$out'" >&2; exit 1; }
  echo "selftest ok: entry path, missing file -> exit 0, empty output"
  printf 'TELEGRAM_TOKEN=1:a\nTELEGRAM_CHAT_ID=2\n' > "$t"
  rc=0; out=$(bash "$0" "$t") || rc=$?
  { [ "$rc" -eq 0 ] && printf %s "$out" | grep -q 'token: "1:a"'; } || { echo "selftest FAIL: entry path, present file" >&2; exit 1; }
  echo "selftest ok: entry path, present file -> exit 0, block emitted"
  exit 0
fi
emit "${1:-$root/.env}"
