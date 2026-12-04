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
