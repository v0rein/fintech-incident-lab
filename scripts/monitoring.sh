#!/usr/bin/env bash
# make monitoring: Prometheus + Alertmanager + Grafana (plain charts, no operator) in namespace `monitoring`.
#   monitoring.sh             install or upgrade (idempotent), then verify the scrape targets are UP
#   monitoring.sh --selftest  the .env helpers on fixtures (fake values), no cluster
# - A missing .env is normal: it is created, gets a generated GRAFANA_ADMIN_PASSWORD, and alerts stay log-only.
# - Telegram receiver only when .env has BOTH TELEGRAM_TOKEN and TELEGRAM_CHAT_ID (chat id must be an integer).
#   The token is written to Secret `alertmanager-telegram` (through a mode-600 temp file, never a command line or a
#   tracked file) and Alertmanager reads it with `bot_token_file`. So it is NOT in the helm values or release Secret
#   and NOT in the Alertmanager config, which the chart stores in ConfigMap `prometheus-alertmanager` (readable
#   cluster-wide by the Prometheus ClusterRole). It IS readable by anyone who can read Secrets in `monitoring`
#   (cluster-admin) and by the Alertmanager pod. The chat id is not secret and sits in that ConfigMap.
# - The Grafana password is generated once into the gitignored .env and into Secret grafana-admin. Never printed.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
envf=${ENV_FILE:-$root/.env}

get() { # $1 key, $2 file: same accepted forms as scripts/falco-telegram.sh
  sed -n "s/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}$1=//p" "$2" 2>/dev/null | tail -n1 | tr -d '\r' \
    | sed -e 's/^"\(.*\)"[[:space:]]*$/\1/' -e "s/^'\(.*\)'[[:space:]]*\$/\1/"
}

# Appends KEY=VALUE to a file, first adding the missing newline if the last line has none. Without it the new pair
# would be glued onto the previous line (TELEGRAM_CHAT_ID=-100GRAFANA_ADMIN_PASSWORD=...) and corrupt both.
append_kv() { # $1 file, $2 key, $3 value
  if [ -s "$1" ] && [ "$(tail -c1 "$1" | od -An -c | tr -d ' ')" != '\n' ]; then printf '\n' >> "$1"; fi
  printf '%s=%s\n' "$2" "$3" >> "$1"
}

# "token" or "chat id" accepted: both present, chat id an integer. Prints nothing and returns 1 otherwise.
tg_ready() { # $1 env file
  local tok chat
  [ -f "$1" ] || return 1
  tok=$(get TELEGRAM_TOKEN "$1"); chat=$(get TELEGRAM_CHAT_ID "$1")
  [ -n "$tok" ] && [ -n "$chat" ] || return 1
  printf %s "$chat" | grep -Eq '^-?[0-9]+$' || { echo "monitoring: TELEGRAM_CHAT_ID is not an integer, Telegram receiver OFF" >&2; return 1; }
}

# Values block for the Alertmanager receiver: references the token by FILE path, never contains it.
am_telegram_values() { # $1 env file
  tg_ready "$1" || return 0
  printf 'alertmanager:\n  extraSecretMounts:\n    - name: telegram\n      mountPath: /etc/telegram/token\n      subPath: token\n      secretName: alertmanager-telegram\n      readOnly: true\n  config:\n    route:\n      receiver: telegram\n    receivers:\n      - name: telegram\n        telegram_configs:\n          - bot_token_file: /etc/telegram/token\n            chat_id: %s\n            send_resolved: true\n' "$(get TELEGRAM_CHAT_ID "$1")"
}

if [ "${1:-}" = "--selftest" ]; then
  t=$(mktemp); trap 'rm -f "$t"' EXIT
  fail() { echo "selftest FAIL: $*" >&2; exit 1; }
  chk() { # $1 label, $2 want ON|OFF, $3 token that must NOT appear in the values block
    out=$(am_telegram_values "$t" 2>/dev/null)
    case "$2" in
      ON)  printf %s "$out" | grep -q 'bot_token_file: /etc/telegram/token' || fail "$1: receiver block missing";;
      OFF) [ -z "$out" ] || fail "$1: expected no block";;
    esac
    [ -z "$3" ] || ! printf %s "$out" | grep -qF -- "$3" || fail "$1: the token is in the values block"
    echo "selftest ok: $1"; }
  printf 'TELEGRAM_TOKEN=111:aaa\nTELEGRAM_CHAT_ID=-100\n' > "$t";                chk plain ON 111:aaa
  printf 'export TELEGRAM_TOKEN="111:aaa"\nTELEGRAM_CHAT_ID=1\r\n' > "$t";         chk 'export+quotes+CRLF' ON 111:aaa
  [ "$(get TELEGRAM_TOKEN "$t")" = 111:aaa ] || fail "token read back"
  printf 'TELEGRAM_TOKEN=a"b\\c\nTELEGRAM_CHAT_ID=1\n' > "$t"
  [ "$(get TELEGRAM_TOKEN "$t")" = 'a"b\c' ] || fail "token with quote and backslash read back"; echo "selftest ok: odd characters in the token are read verbatim"
  printf 'TELEGRAM_TOKEN=111:aaa\n' > "$t";                                        chk 'chat id missing' OFF ''
  printf 'TELEGRAM_TOKEN=111:aaa\nTELEGRAM_CHAT_ID=abc\n' > "$t";                  chk 'chat id not an integer' OFF ''
  : > "$t";                                                                        chk 'empty .env' OFF ''
  rm -f "$t";                                                                      chk 'no .env' OFF ''
  # Missing file through the real entry path under `set -e`.
  rc=0; out=$(bash -c 'set -euo pipefail; . <(sed -n "/^get()/,/^}/p;/^tg_ready()/,/^}/p;/^am_telegram_values()/,/^}/p" "$0"); am_telegram_values /nonexistent/.env' "$0" 2>&1) || rc=$?
  { [ "$rc" -eq 0 ] && [ -z "$out" ]; } || fail "missing file rc=$rc out='$out'"
  echo "selftest ok: missing file -> exit 0, empty output"
  # append_kv: the last line has no trailing newline (the case that glued GRAFANA_ADMIN_PASSWORD onto TELEGRAM_CHAT_ID).
  printf 'TELEGRAM_TOKEN=111:aaa\nTELEGRAM_CHAT_ID=-100' > "$t"; append_kv "$t" GRAFANA_ADMIN_PASSWORD abc123
  [ "$(get TELEGRAM_CHAT_ID "$t")" = -100 ] && [ "$(get GRAFANA_ADMIN_PASSWORD "$t")" = abc123 ] && [ "$(wc -l < "$t")" -eq 3 ] \
    || fail "append_kv onto a file without a trailing newline corrupted it: $(tr '\n' '|' < "$t")"
  echo "selftest ok: append_kv, last line without trailing newline -> three intact lines"
  printf 'A=1\n' > "$t"; append_kv "$t" B 2
  [ "$(wc -l < "$t")" -eq 2 ] && [ "$(get A "$t")" = 1 ] && [ "$(get B "$t")" = 2 ] || fail "append_kv with trailing newline"
  : > "$t"; append_kv "$t" B 2; [ "$(wc -l < "$t")" -eq 1 ] || fail "append_kv onto an empty file added a blank line"
  echo "selftest ok: append_kv, trailing newline and empty file -> no blank lines"
  exit 0
fi

export KUBECONFIG=${KUBECONFIG:-$root/.kube/config}
set -a; . "$root/tools.env"; set +a
ns=monitoring
tmp=$(mktemp -d); chmod 700 "$tmp"; trap 'rm -rf "$tmp"' EXIT

# .env: create if missing, add the Grafana password once.
touch "$envf"; chmod 600 "$envf"
pw=$(get GRAFANA_ADMIN_PASSWORD "$envf")
if [ -z "$pw" ]; then
  pw=$(openssl rand -hex 16)
  append_kv "$envf" GRAFANA_ADMIN_PASSWORD "$pw"
  echo "monitoring: generated GRAFANA_ADMIN_PASSWORD into $(basename "$envf") (not printed)"
fi

kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
{ printf 'admin-user=admin\n'; printf 'admin-password=%s\n' "$pw"; } > "$tmp/grafana-admin.env"
gbefore=$(kubectl -n "$ns" get secret grafana-admin -o jsonpath='{.data.admin-password}' 2>/dev/null || true)
kubectl -n "$ns" create secret generic grafana-admin --from-env-file="$tmp/grafana-admin.env" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
gafter=$(kubectl -n "$ns" get secret grafana-admin -o jsonpath='{.data.admin-password}')
kubectl -n "$ns" create configmap grafana-dashboards --from-file=lab-slo.json="$root/monitoring/dashboard.json" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# Prometheus values: pinned server digest + the SLO rules (monitoring/rules.yaml, the file test-slo tests) + optional Telegram.
{
  echo "server:"; echo "  image:"; echo "    digest: ${PROMETHEUS_IMAGE#*@}"
  echo "serverFiles:"; echo "  alerting_rules.yml:"; sed 's/^/    /' "$root/monitoring/rules.yaml"
} > "$tmp/prom-extra.yaml"
if tg_ready "$envf"; then
  # Token to a Secret (mode-600 temp file, no command line). Changing it needs an Alertmanager pod restart: a subPath mount does not refresh.
  printf %s "$(get TELEGRAM_TOKEN "$envf")" > "$tmp/token"; chmod 600 "$tmp/token"
  before=$(kubectl -n "$ns" get secret alertmanager-telegram -o jsonpath='{.data.token}' 2>/dev/null || true)
  kubectl -n "$ns" create secret generic alertmanager-telegram --from-file=token="$tmp/token" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  after=$(kubectl -n "$ns" get secret alertmanager-telegram -o jsonpath='{.data.token}')
  am_telegram_values "$envf" >> "$tmp/prom-extra.yaml"
  echo "monitoring: Alertmanager Telegram receiver ON (token in Secret alertmanager-telegram, not in any ConfigMap or helm value)"
  [ -z "$before" ] || [ "$before" = "$after" ] || kubectl -n "$ns" delete pod -l app.kubernetes.io/name=alertmanager --wait=false >/dev/null
else
  kubectl -n "$ns" delete secret alertmanager-telegram --ignore-not-found >/dev/null
  echo "monitoring: Alertmanager Telegram receiver OFF (no TELEGRAM_TOKEN + integer TELEGRAM_CHAT_ID in .env), alerts are log-only"
fi
chmod 600 "$tmp/prom-extra.yaml"

helm repo add prometheus-community https://prometheus-community.github.io/helm-charts --force-update >/dev/null
helm repo add grafana https://grafana.github.io/helm-charts --force-update >/dev/null
helm upgrade --install prometheus prometheus-community/prometheus --version "$PROMETHEUS_CHART_VERSION" -n "$ns" \
  -f "$root/monitoring/prometheus-values.yaml" -f "$tmp/prom-extra.yaml" --wait --timeout 5m >/dev/null
helm upgrade --install grafana grafana/grafana --version "$GRAFANA_CHART_VERSION" -n "$ns" \
  -f "$root/monitoring/grafana-values.yaml" --wait --timeout 5m >/dev/null
# Grafana reads the admin password only when it first creates its database (emptyDir here), so a changed password needs a restart.
[ -z "$gbefore" ] || [ "$gbefore" = "$gafter" ] || { kubectl -n "$ns" rollout restart deploy/grafana >/dev/null; echo "monitoring: Grafana admin password changed, restarting Grafana"; }
kubectl -n "$ns" rollout status deploy/prometheus-server --timeout=180s
kubectl -n "$ns" rollout status deploy/grafana --timeout=180s
kubectl -n "$ns" rollout status sts/prometheus-alertmanager --timeout=180s

# Loud check, not "helm said ok": each scrape target must be UP and the rules loaded.
prom() { kubectl get --raw "/api/v1/namespaces/$ns/services/prometheus-server:80/proxy$1"; }
up() { # $1 job: prints 1 if its target is up. Output captured first: `grep -q` in a pipe closes it early and
  # pipefail would turn the resulting SIGPIPE into a false "down".
  local t; t=$(prom /api/v1/targets 2>/dev/null | tr '{' '\n') || { echo 0; return; }
  # one line per target object holds both its job label and its health
  if grep -F "\"job\":\"$1\"" <<< "$t" | grep -F '"health":"up"' >/dev/null; then echo 1; else echo 0; fi
}
for job in api falcosidekick; do
  ok=0; for _ in $(seq 40); do [ "$(up $job)" = 1 ] && { ok=1; break; }; sleep 3; done
  [ "$ok" = 1 ] || { echo "monitoring FAIL: scrape target '$job' is not UP after 120 s (is the app up? NetworkPolicy?)" >&2; exit 1; }
  echo "monitoring ok: target $job UP"
done
# The ConfigMap reaches the pod through the kubelet sync (up to ~1 min) and then the config reloader, so poll.
alerts="ApiErrorBudgetBurn ApiLatencyBudgetBurn ApiDown ApiNoTraffic ApiRequestsCanceledHigh"
missing=x
for _ in $(seq 40); do
  rules=$(prom /api/v1/rules 2>/dev/null || true); missing=
  for a in $alerts; do grep -Fq "\"name\":\"$a\"" <<< "$rules" || missing="$missing $a"; done
  [ -z "$missing" ] && break; sleep 3
done
[ -z "$missing" ] || { echo "monitoring FAIL: alert(s) not loaded after 120 s:$missing" >&2; exit 1; }
echo "monitoring ok: rules loaded (slo:* recording rules, 5 alerts)"
echo "Grafana: kubectl -n $ns port-forward svc/grafana 3000:80   user admin, password = GRAFANA_ADMIN_PASSWORD in .env"
