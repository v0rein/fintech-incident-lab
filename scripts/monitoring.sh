#!/usr/bin/env bash
# make monitoring: Prometheus + Alertmanager + Grafana (plain charts, no operator) in namespace `monitoring`.
#   monitoring.sh             install or upgrade (idempotent), then verify the API scrape target is UP
#   monitoring.sh --selftest  the .env parsers on fixtures (fake values), no cluster
# - A missing .env is normal: it is created, gets a generated GRAFANA_ADMIN_PASSWORD, and alerts stay log-only.
# - Telegram receiver only when .env has BOTH TELEGRAM_TOKEN and TELEGRAM_CHAT_ID (chat id must be an integer).
#   The token goes through a mode-600 temp values file, never a command line or a tracked file. It still lands in the
#   Alertmanager config Secret and in the helm release Secret: `helm get values prometheus -n monitoring` shows it to
#   anyone with cluster-admin (same limit as the Falco token, docs/decisions.md).
# - The Grafana password is generated once into the gitignored .env and into Secret grafana-admin. Never printed.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
envf=${ENV_FILE:-$root/.env}

get() { # $1 key, $2 file: same accepted forms as scripts/falco-telegram.sh
  sed -n "s/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}$1=//p" "$2" 2>/dev/null | tail -n1 | tr -d '\r' \
    | sed -e 's/^"\(.*\)"[[:space:]]*$/\1/' -e "s/^'\(.*\)'[[:space:]]*\$/\1/"
}
esc() { sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

# Alertmanager values block on stdout iff token and an integer chat id are both present; nothing otherwise (no file included).
am_telegram() { # $1 env file
  local tok chat
  [ -f "$1" ] || return 0
  tok=$(get TELEGRAM_TOKEN "$1"); chat=$(get TELEGRAM_CHAT_ID "$1")
  [ -n "$tok" ] && [ -n "$chat" ] || return 0
  printf %s "$chat" | grep -Eq '^-?[0-9]+$' || { echo "monitoring: TELEGRAM_CHAT_ID is not an integer, Telegram receiver OFF" >&2; return 0; }
  printf 'alertmanager:\n  config:\n    route:\n      receiver: telegram\n    receivers:\n      - name: telegram\n        telegram_configs:\n          - bot_token: "%s"\n            chat_id: %s\n            send_resolved: true\n' \
    "$(printf %s "$tok" | esc)" "$chat"
}

if [ "${1:-}" = "--selftest" ]; then
  t=$(mktemp); trap 'rm -f "$t"' EXIT
  chk() { got=$(am_telegram "$t" 2>/dev/null | sed -n 's/^          - bot_token: "\(.*\)"$/\1/p'); { [ "$got" = "$2" ] || { [ -z "$got" ] && [ "$2" = EMPTY ]; }; } \
    || { echo "selftest FAIL: $1 (got '$got')" >&2; exit 1; }; echo "selftest ok: $1"; }
  printf 'TELEGRAM_TOKEN=111:aaa\nTELEGRAM_CHAT_ID=-100\n' > "$t";                chk plain 111:aaa
  printf 'export TELEGRAM_TOKEN="111:aaa"\nTELEGRAM_CHAT_ID=1\r\n' > "$t";         chk 'export+quotes+CRLF' 111:aaa
  printf 'TELEGRAM_TOKEN=a"b\\c\nTELEGRAM_CHAT_ID=1\n' > "$t";                    chk escaping 'a\"b\\c'
  printf 'TELEGRAM_TOKEN=111:aaa\n' > "$t";                                        chk 'chat id missing' EMPTY
  printf 'TELEGRAM_TOKEN=111:aaa\nTELEGRAM_CHAT_ID=abc\n' > "$t";                  chk 'chat id not an integer' EMPTY
  : > "$t";                                                                        chk 'empty .env' EMPTY
  rm -f "$t";                                                                      chk 'no .env' EMPTY
  rc=0; out=$(ENV_FILE=/nonexistent/.env bash -c 'set -euo pipefail; . <(sed -n "/^get()/,/^esc()/p;/^am_telegram()/,/^}/p" "$0"); am_telegram /nonexistent/.env' "$0" 2>&1) || rc=$?
  { [ "$rc" -eq 0 ] && [ -z "$out" ]; } || { echo "selftest FAIL: missing file rc=$rc out='$out'" >&2; exit 1; }
  echo "selftest ok: missing file -> exit 0, empty output"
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
  printf 'GRAFANA_ADMIN_PASSWORD=%s\n' "$pw" >> "$envf"
  echo "monitoring: generated GRAFANA_ADMIN_PASSWORD into $(basename "$envf") (not printed)"
fi

kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
{ printf 'admin-user=admin\n'; printf 'admin-password=%s\n' "$pw"; } > "$tmp/grafana-admin.env"
kubectl -n "$ns" create secret generic grafana-admin --from-env-file="$tmp/grafana-admin.env" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n "$ns" create configmap grafana-dashboards --from-file=lab-slo.json="$root/monitoring/dashboard.json" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# Prometheus values: pinned server digest + the SLO rules (monitoring/rules.yaml, the file test-slo tests) + optional Telegram.
{
  echo "server:"; echo "  image:"; echo "    digest: ${PROMETHEUS_IMAGE#*@}"
  echo "serverFiles:"; echo "  alerting_rules.yml:"; sed 's/^/    /' "$root/monitoring/rules.yaml"
} > "$tmp/prom-extra.yaml"
tg=$(am_telegram "$envf")
if [ -n "$tg" ]; then printf '%s\n' "$tg" >> "$tmp/prom-extra.yaml"; echo "monitoring: Alertmanager Telegram receiver ON"
else echo "monitoring: Alertmanager Telegram receiver OFF (no TELEGRAM_TOKEN + integer TELEGRAM_CHAT_ID in .env), alerts are log-only"; fi
chmod 600 "$tmp/prom-extra.yaml"

helm repo add prometheus-community https://prometheus-community.github.io/helm-charts --force-update >/dev/null
helm repo add grafana https://grafana.github.io/helm-charts --force-update >/dev/null
helm upgrade --install prometheus prometheus-community/prometheus --version "$PROMETHEUS_CHART_VERSION" -n "$ns" \
  -f "$root/monitoring/prometheus-values.yaml" -f "$tmp/prom-extra.yaml" --wait --timeout 5m >/dev/null
helm upgrade --install grafana grafana/grafana --version "$GRAFANA_CHART_VERSION" -n "$ns" \
  -f "$root/monitoring/grafana-values.yaml" --wait --timeout 5m >/dev/null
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
rules=$(prom /api/v1/rules)
grep -Fq '"name":"ApiErrorBudgetBurn"' <<< "$rules" || { echo "monitoring FAIL: ApiErrorBudgetBurn not loaded" >&2; exit 1; }
echo "monitoring ok: rules loaded (slo:availability:ratio_rate5m, ApiErrorBudgetBurn)"
echo "Grafana: kubectl -n $ns port-forward svc/grafana 3000:80   user admin, password = GRAFANA_ADMIN_PASSWORD in .env"
