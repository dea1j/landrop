SHELL := /bin/sh

BINARY  := landrop
BIN_DIR := bin
MODULE  := github.com/dea1j/landrop

GO := $(shell command -v go 2>/dev/null || echo /usr/local/go/bin/go)
STATICCHECK := $(shell command -v staticcheck 2>/dev/null || echo $(HOME)/go/bin/staticcheck)
GOLANGCI_LINT := $(shell command -v golangci-lint 2>/dev/null)

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(MODULE)/internal/cli.Version=$(VERSION) \
	-X $(MODULE)/internal/cli.Commit=$(COMMIT) \
	-X $(MODULE)/internal/cli.Date=$(DATE)

PLATFORMS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64

.PHONY: help build test race fuzz vet lint check cross-build clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

build: ## Build local binary into bin/landrop
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) ./cmd/landrop

test: ## Run unit and integration tests
	$(GO) test -count=1 ./...

race: ## Run all tests with the Go race detector enabled
	$(GO) test -race -count=1 ./...

fuzz: ## Run filename sanitizer fuzz smoke test (10s)
	$(GO) test -fuzz=FuzzSanitizeFilename -fuzztime=10s ./internal/security

vet: ## Run go vet across all packages
	$(GO) vet ./...

lint: ## Run golangci-lint (or fallback to staticcheck + go vet)
	@if [ -n "$(GOLANGCI_LINT)" ]; then \
		$(GOLANGCI_LINT) run; \
	elif [ -x "$(STATICCHECK)" ]; then \
		$(STATICCHECK) ./...; \
	else \
		echo "Neither golangci-lint nor staticcheck found; running go vet only."; \
		$(GO) vet ./...; \
	fi

check: vet lint race ## Run standard quality gate (vet, lint, race tests)

cross-build: ## Verify CGO_ENABLED=0 builds across all 5 release targets
	@for target in $(PLATFORMS); do \
		os=$${target%/*}; \
		arch=$${target#*/}; \
		echo "Building $$os/$$arch..."; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o /dev/null ./cmd/landrop || exit 1; \
	done

clean: ## Remove build and release artifacts
	rm -rf $(BIN_DIR) dist
