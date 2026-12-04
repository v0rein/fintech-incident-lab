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
image-v1:
	docker build --target runtime-unsafe -t $(REGISTRY)/api:v1 .

image-v2:
	docker build --target runtime -t $(REGISTRY)/api:v2 .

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
.PHONY: up down smoke

up: cluster image-v1
	docker push $(REGISTRY)/api:v1
	kubectl create namespace lab --dry-run=client -o yaml | kubectl apply -f -
	set -e; \
	pw=$$(kubectl -n lab get secret db -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true); \
	[ -n "$$pw" ] || pw=$$(sed -n 's/^DB_PASSWORD=//p' .env 2>/dev/null | tail -n1); \
	[ -n "$$pw" ] || pw=$$(openssl rand -hex 16); \
	printf %s "$$pw" | kubectl -n lab create secret generic db --from-file=password=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -; \
	touch .env; { grep -v '^DB_PASSWORD=' .env || true; echo "DB_PASSWORD=$$pw"; } > .env.new; mv .env.new .env; chmod 600 .env
	kubectl apply -f deploy/postgres.yaml
	kubectl -n lab rollout status deploy/postgres --timeout=180s
	kubectl apply -f deploy/api.yaml
	kubectl -n lab rollout status deploy/api --timeout=180s

down: cluster-down

smoke:
	bash scripts/smoke.sh
