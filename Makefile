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

.PHONY: test test-int vet-unsafe image-v1 image-v2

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
