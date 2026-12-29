---
name: release-check
description: >-
  Runs the full pre-release verification gate for landrop: race-enabled tests,
  static analysis, fuzz smoke test, 5-platform cross-compilation, and GoReleaser
  config validation. Use this skill before tagging a release, cutting a PR, or
  when the user asks to verify release readiness.
---

# `landrop` Release Readiness Runbook

Execute every gate in order and stop to fix failures before proceeding to tagging.

## 1. Test Suite & Race Detector

```bash
go test -race -count=1 ./...
```

Confirm zero test failures, zero data races, and no skipped critical integration tests.

## 2. Static Analysis & Linting

```bash
go vet ./...
staticcheck ./...
```

If `golangci-lint` is available locally:

```bash
golangci-lint run
```

## 3. Fuzz Smoke Check

```bash
go test -fuzz=FuzzSanitizeFilename -fuzztime=10s ./internal/security
```

Ensure no crashers are generated under `testdata/fuzz/`.

## 4. Five-Target Cross-Compilation Matrix

Verify clean native builds across all release targets without CGo:

```bash
for target in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64; do
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/landrop || exit 1
done
```

## 5. Binary & Release Config Sanity

- Build locally (`make build`) and verify `./bin/landrop version` and `./bin/landrop --help`.
- Verify `git status` is clean and `go mod tidy` produces no diff.
- If `goreleaser` is installed, run `goreleaser check`.

## 6. Output Summary

Report a concise pass/fail table for all 5 gates and flag any skipped optional tools (`golangci-lint`, `goreleaser`) clearly.
