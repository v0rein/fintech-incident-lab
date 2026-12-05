SHELL := /bin/bash
BIN := $(CURDIR)/.bin
KUBECONFIG := $(CURDIR)/.kube/config
export KUBECONFIG
export PATH := $(BIN):$(PATH)

.PHONY: tools doctor

tools:
	BIN=$(BIN) bash scripts/install-tools.sh

doctor:
	BIN=$(BIN) bash scripts/doctor.sh

.PHONY: cluster cluster-down

cluster:
	bash scripts/cluster.sh up

cluster-down:
	bash scripts/cluster.sh down

# Go runs only inside a pinned image; the host has no Go toolchain.
GO_IMAGE := golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
PG_IMAGE := postgres:16.16-alpine3.24@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
REGISTRY := localhost:5001
GO_RUN := docker run --rm -v $(CURDIR):/src -w /src -v lab-gomod:/go/pkg/mod -v lab-gocache:/root/.cache/go-build -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false $(GO_IMAGE)

.PHONY: test test-int vet-unsafe image-v1 image-v2 check-images

test:
	$(GO_RUN) go test ./...

# Throwaway Postgres on a private network, torn down on exit. Small on purpose
# (Docker VM is shared with the kind cluster). A missing DB fails the test, never skips it.
test-int:
	set -e; net=lab-testint-$$$$; pg=$$net-pg; \
	trap 'docker rm -f $$pg >/dev/null 2>&1; docker network rm $$net >/dev/null 2>&1' EXIT; \
	docker network create $$net >/dev/null; \
	docker run -d --name $$pg --network $$net -m 256m --tmpfs /var/lib/postgresql/data \
	  -e POSTGRES_HOST_AUTH_METHOD=trust $(PG_IMAGE) -c max_connections=100 -c fsync=off >/dev/null; \
	for i in $$(seq 60); do docker exec $$pg pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done; \
	docker exec $$pg pg_isready -U postgres; \
	docker run --rm --network $$net -v $(CURDIR):/src -w /src -v lab-gomod:/go/pkg/mod -v lab-gocache:/root/.cache/go-build \
	  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e TEST_DATABASE_URL=postgres://postgres@$$pg:5432/postgres?sslmode=disable \
	  $(GO_IMAGE) go test -tags integration -count=1 -v -run 'Postgres' ./internal/store/

vet-unsafe:
	$(GO_RUN) go vet -tags lab_unsafe ./...

# v1 = deliberately vulnerable lab image, v2 = fixed, shell-less image.
# --provenance=false --sbom=false: the default attestation embeds a timestamp, so every rebuild got a new
# digest (and `make up` would re-sign and roll the Deployment each run). Without it the digest is stable.
image-v1:
	docker build --provenance=false --sbom=false --target runtime-unsafe -t $(REGISTRY)/api:v1 .

image-v2:
	docker build --provenance=false --sbom=false --target runtime -t $(REGISTRY)/api:v2 .

# Gate: v2 must have no shell and no trace of the unsafe /diag; v1 must have both.
# Exits non-zero on any mismatch (becomes a CI gate in Task 8).
check-images: image-v1 image-v2
	set -e; fail=0; tmp=$$(mktemp -d); \
	trap 'rm -rf $$tmp; docker rm -f lab-chk-v1 lab-chk-v2 >/dev/null 2>&1' EXIT; \
	if docker run --rm --entrypoint /bin/sh $(REGISTRY)/api:v2 -c true >/dev/null 2>&1; then echo "FAIL v2 has /bin/sh"; fail=1; else echo "ok   v2 has no /bin/sh"; fi; \
	if docker run --rm $(REGISTRY)/api:v1 /bin/sh -c true >/dev/null 2>&1; then echo "ok   v1 has /bin/sh"; else echo "FAIL v1 has no /bin/sh"; fail=1; fi; \
	docker create --name lab-chk-v1 $(REGISTRY)/api:v1 >/dev/null; docker cp lab-chk-v1:/usr/local/bin/api $$tmp/v1; \
	docker create --name lab-chk-v2 $(REGISTRY)/api:v2 >/dev/null; docker cp lab-chk-v2:/usr/local/bin/api $$tmp/v2; \
	n1=$$(grep -ac 'getent hosts' $$tmp/v1 || true); n2=$$(grep -ac 'getent hosts' $$tmp/v2 || true); \
	if [ "$$n1" -ge 1 ]; then echo "ok   v1 binary contains the unsafe command string"; else echo "FAIL v1 binary lacks it"; fail=1; fi; \
	if [ "$$n2" -eq 0 ]; then echo "ok   v2 binary does not contain it"; else echo "FAIL v2 binary contains it"; fail=1; fi; \
	exit $$fail

# Deploy to kind. Idempotent: the DB password is reused from the in-cluster Secret, else .env, else generated
# (hex = URL-safe, it goes into DATABASE_URL). .env is gitignored and kept in sync with the Secret.
# Order: Kyverno + policies first, then build/push/SIGN the api image and deploy it BY DIGEST. A rebuild
# that changes the digest would otherwise leave the tag pointing at an unsigned image and every new pod would be denied.
# deploy/api.yaml keeps the tag; the digest is substituted at apply time and never committed.
#
# WHICH IMAGE: API_VERSION = v1 (deliberately vulnerable, the pre-incident state) or v2 (the fix). Default: the
# content of the gitignored `.api-version` written by scripts/recover.sh, else v1. So after a recovery a plain
# `make up` KEEPS v2 instead of silently reverting the fix. Back to the vulnerable pre-incident state for a repeat
# demo: `make incident-reset`. One-off override: `make up API_VERSION=v1`.
API_VERSION ?= $(shell cat .api-version 2>/dev/null || echo v1)

.PHONY: up down smoke api-push api-apply incident-reset

up: cluster image-$(API_VERSION) kyverno policies
	@echo "make up: deploying api image $(API_VERSION)"
	$(MAKE) --no-print-directory api-push API_VERSION=$(API_VERSION)
	kubectl create namespace lab --dry-run=client -o yaml | kubectl apply -f -
	set -e; \
	pw=$$(kubectl -n lab get secret db -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true); \
	[ -n "$$pw" ] || pw=$$(sed -n 's/^DB_PASSWORD=//p' .env 2>/dev/null | tail -n1); \
	[ -n "$$pw" ] || pw=$$(openssl rand -hex 16); \
	printf %s "$$pw" | kubectl -n lab create secret generic db --from-file=password=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -; \
	touch .env; { grep -v '^DB_PASSWORD=' .env || true; echo "DB_PASSWORD=$$pw"; } > .env.new; mv .env.new .env; chmod 600 .env
	kubectl apply -f deploy/postgres.yaml
	kubectl -n lab rollout status deploy/postgres --timeout=180s
	$(MAKE) --no-print-directory api-apply
	$(MAKE) --no-print-directory netpol

# Push $(API_VERSION) to the local registry, sign the pushed digest unless it already verifies, remember it in .api-digest.
# Two recipe lines after the check, on purpose. GNU make executes a recipe line that contains $(MAKE) EVEN UNDER `make -n`, so
# the line with $(MAKE) (the signing one) has no side effect of its own: it only reads .api-digest and verifies. The push and
# the write of .api-digest are in a line WITHOUT $(MAKE), which `make -n` only prints. (Before the split, `make -n up` ran the
# whole logical line and overwrote .api-digest with an empty digest.)
api-push:
	@case "$(API_VERSION)" in v1|v2) ;; *) echo "API_VERSION must be v1 or v2, got '$(API_VERSION)'" >&2; exit 2;; esac
	set -e; \
	out=$$(docker push $(REGISTRY)/api:$(API_VERSION)); echo "$$out" | tail -n1; \
	digest=$$(echo "$$out" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -n1); \
	[ -n "$$digest" ] || { echo "no digest in docker push output" >&2; exit 1; }; \
	echo "$$digest" > .api-digest
	set -e; digest=$$(cat .api-digest); \
	if cosign verify --key policies/cosign.pub --insecure-ignore-tlog=true $(REGISTRY)/api@$$digest >/dev/null 2>&1; then \
	  echo "api@$$digest already signed"; else $(MAKE) --no-print-directory sign IMAGE=$(REGISTRY)/api@$$digest; fi

# Apply deploy/api.yaml with the digest from .api-digest (never a tag) and wait for the rollout.
api-apply:
	set -e; digest=$$(cat .api-digest); tmp=$$(mktemp); trap 'rm -f $$tmp' EXIT; \
	sed "s#image: kind-registry:5000/api:[^ ]*#image: kind-registry:5000/api@$$digest#" deploy/api.yaml > $$tmp; \
	grep -q 'image: kind-registry:5000/api@sha256:' $$tmp || { echo "rendered api manifest has no digest image; refusing to apply a tag" >&2; exit 1; }; \
	kubectl apply -f $$tmp
	kubectl -n lab rollout status deploy/api --timeout=180s

# Back to the pre-incident state for a repeat demo: the vulnerable v1 image, same cluster, same (already rotated)
# DB password. The password is NOT reset: it is rotated by every run, and what the next run rotates away from is
# simply whatever is current. Forget `.api-version`, then `make up` with v1 (re-signs nothing new: v1 is already signed).
incident-reset:
	rm -f .api-version
	$(MAKE) up API_VERSION=v1

# Default-deny plus the explicit allows for namespace lab. Applied by `make up` only AFTER the app is Ready, so a
# fresh cluster ends in the same state as a running one. Idempotent. `make attack` removes and re-applies it in stage 3.
.PHONY: netpol
netpol:
	kubectl apply -f deploy/networkpolicy.yaml

# `down` also forgets .api-version: a new cluster starts from the vulnerable v1 again (otherwise `make down && make up`
# would deploy v2 and `make attack` stage 1 would fail against it).
down: cluster-down
	rm -f .api-version

smoke:
	bash scripts/smoke.sh

# Admission policies. Chart version comes from tools.env (single source with kyverno/values.yaml).
KYVERNO_CHART_VERSION := $(shell sed -n 's/^KYVERNO_CHART_VERSION=//p' tools.env)

.PHONY: kyverno policies test-policies sign demo-admission

kyverno:
	helm repo add kyverno https://kyverno.github.io/kyverno/ --force-update >/dev/null
	helm upgrade --install kyverno kyverno/kyverno --version $(KYVERNO_CHART_VERSION) -n kyverno --create-namespace \
	  -f kyverno/values.yaml --wait --timeout 5m

policies:
	kubectl apply -f policies/verify-signature.yaml -f policies/pod-hardening.yaml

# Offline: the hardening cases run in the kyverno CLI; the signature policy can only be parsed and its CEL
# compiled (kyverno apply needs no registry for that). Signed/unsigned is proven live by `make demo-admission`.
test-policies:
	kyverno test policies/tests
	bash scripts/check-reasons.sh
	kyverno apply policies/verify-signature.yaml --resource policies/tests/parse-only-pod.yaml >/dev/null

# make sign IMAGE=localhost:5001/api@sha256:... (digest refs only). The password is read from a file, never printed.
# --new-bundle-format=false: Kyverno 1.20 cannot read cosign 3's OCI-referrer bundle from the HTTP registry.
# These deprecated flags (--new-bundle-format=false, --use-signing-config=false) work with the cosign pin COSIGN_VERSION=v3.1.6 in tools.env; re-check them when it is bumped.
sign:
	@case "$(IMAGE)" in *@sha256:*) ;; *) echo "usage: make sign IMAGE=<repo>@sha256:<digest>" >&2; exit 2;; esac
	@COSIGN_PASSWORD="$$(cat .keys/cosign.password)" cosign sign --yes --key .keys/cosign.key \
	  --new-bundle-format=false --use-signing-config=false --tlog-upload=false $(IMAGE)

demo-admission:
	bash scripts/demo-admission.sh

# Runtime detection. Chart version from tools.env. The lab rules (falco/rules.yaml) ride along as customRules so
# they are versioned in this repo. Telegram is added only when .env has BOTH TELEGRAM_TOKEN and TELEGRAM_CHAT_ID;
# otherwise alerts stay in the Falcosidekick log (`make events`). A missing .env is not an error. The token goes
# into a mode-600 temp values file, never onto a command line, never into a tracked file.
FALCO_CHART_VERSION := $(shell sed -n 's/^FALCO_CHART_VERSION=//p' tools.env)

.PHONY: falco lint-falco events

falco: lint-falco
	helm repo add falcosecurity https://falcosecurity.github.io/charts --force-update >/dev/null
	set -e; tmp=$$(mktemp); trap 'rm -f $$tmp' EXIT; chmod 600 $$tmp; \
	{ echo "customRules:"; echo "  lab-rules.yaml: |-"; sed 's/^/    /' falco/rules.yaml; } > $$tmp; \
	tg=$$(bash scripts/falco-telegram.sh); \
	if [ -n "$$tg" ]; then printf '%s\n' "$$tg" >> $$tmp; echo "falco: Telegram output ON"; \
	else echo "falco: Telegram output OFF (no TELEGRAM_TOKEN + TELEGRAM_CHAT_ID in .env), alerts go to logs only"; fi; \
	helm upgrade --install falco falcosecurity/falco --version $(FALCO_CHART_VERSION) -n falco --create-namespace \
	  -f falco/values.yaml -f $$tmp --wait --timeout 5m
	kubectl -n falco rollout status ds/falco --timeout=180s
	bash scripts/check-falco-loaded.sh

# Offline: validates falco/rules.yaml with the pinned Falco image, after proving the linter itself rejects an
# empty and a broken file.
lint-falco:
	bash scripts/lint-falco.sh --selftest
	bash scripts/falco-telegram.sh --selftest
	bash scripts/lint-falco.sh

# Alerts as Falcosidekick received them (JSON payloads). make events SINCE=2m RULE='Lab API' FOLLOW=1
SINCE ?= 10m
RULE ?=
events:
	@kubectl -n falco logs deploy/falco-falcosidekick --since=$(SINCE) $(if $(FOLLOW),-f,) | grep --line-buffered "Falco's payload" | grep --line-buffered -F -- '$(RULE)'

# Stages 1 to 3 against the lab's own API. make attack RUN=t1 ; the run id names evidence/<RUN>/.
# selfcheck is pure Python (no cluster) and is a CI gate: MTTD/MTTR arithmetic and its failure modes.
RUN ?=
.PHONY: attack selfcheck incident

attack:
	@[ -n "$(RUN)" ] || { echo "usage: make attack RUN=<id>" >&2; exit 2; }
	python3 scripts/timeline.py --selfcheck
	bash scripts/attack.sh $(RUN)

selfcheck:
	python3 scripts/timeline.py --selfcheck
	python3 scripts/incident_report.py --selfcheck
	python3 scripts/check-doc-links.py --selfcheck
	python3 scripts/check-doc-links.py

# The whole incident (Task 12), about 25 minutes: steady load, stages 1 to 3, CPU burn, wait for the alerts, recover
# (v2 by signed digest, DB credential rotation, old sessions terminated), wait until the SLO is back inside budget,
# evidence/<RUN>/summary.md. Needs the pre-incident state (v1): after a run use `make incident-reset` first.
incident:
	@[ -n "$(RUN)" ] || { echo "usage: make incident RUN=<id>" >&2; exit 2; }
	python3 scripts/timeline.py --selfcheck
	python3 scripts/incident_report.py --selfcheck
	bash scripts/incident.sh $(RUN)

# SLO rules + dashboards (Task 11). Chart versions and the Prometheus image digest come from tools.env.
# test-slo runs promtool from the SAME pinned Prometheus image the server runs (no host install): the rules are
# checked for syntax, then unit-tested (healthy then 5% errors fires only late; 409/422/400 never fire).
# monitoring installs Prometheus + Alertmanager + Grafana in namespace `monitoring` and fails unless the API and
# Falcosidekick scrape targets are UP. Works with no .env (log-only alerts; the Grafana password is generated into .env).
PROMETHEUS_IMAGE := $(shell sed -n 's/^PROMETHEUS_IMAGE=//p' tools.env)

.PHONY: test-slo monitoring

test-slo:
	@[ -n "$(PROMETHEUS_IMAGE)" ] || { echo "PROMETHEUS_IMAGE missing in tools.env" >&2; exit 2; }
	docker run --rm --entrypoint promtool -v $(CURDIR)/monitoring:/m:ro $(PROMETHEUS_IMAGE) check rules /m/rules.yaml
	docker run --rm --entrypoint promtool -v $(CURDIR)/monitoring:/m:ro $(PROMETHEUS_IMAGE) test rules /m/tests/slo_test.yaml
	bash scripts/monitoring.sh --selftest

monitoring:
	bash scripts/monitoring.sh

# Azure half of stage 4 (Task 13): written and statically checked only, NEVER applied (terraform/azure/README.md).
# Same pins as secure-batch-pipeline. No Azure credentials involved: init -backend=false only downloads the provider.
# -lockfile=readonly fails if .terraform.lock.hcl and versions.tf disagree. Checkov must print a terraform section, or
# it may have scanned nothing. A finding fails the target; accepted ones are inline `checkov:skip` comments with a reason.
TF_IMAGE := hashicorp/terraform:1.17.2@sha256:6e9c1e647c31a960dc9b59e13272f9111d90010c10b717f77ffb324767660475
CHECKOV_IMAGE := bridgecrew/checkov:3.4.5@sha256:122602cf32cc72286155d39f1f234b7b594818f7b8d7fdf490701620e521368b
TF_AZURE := docker run --rm -v $(CURDIR)/terraform/azure:/w -w /w $(TF_IMAGE)

.PHONY: tf-azure-check

tf-azure-check:
	$(TF_AZURE) fmt -check -recursive
	$(TF_AZURE) init -backend=false -input=false -lockfile=readonly
	$(TF_AZURE) validate
	set -e; tmp=$$(mktemp); trap 'rm -f $$tmp' EXIT; rc=0; \
	docker run --rm -e CKV_SKIP_PACKAGE_UPDATE_CHECK=True -v $(CURDIR):/w:ro -w /w $(CHECKOV_IMAGE) -d terraform/azure --framework terraform --compact --quiet > $$tmp || rc=$$?; \
	cat $$tmp; \
	grep -q '^terraform scan results' $$tmp || { echo "checkov terraform framework did not run" >&2; exit 1; }; \
	exit $$rc
