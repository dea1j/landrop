---
name: security-audit
description: >-
  Runs a targeted security verification checklist for landrop. Use this skill
  before merging security-sensitive changes, after modifying HTTP handlers,
  auth/PIN logic, filename sanitization, file I/O, or the embedded Web UI, or
  whenever the user asks for a security audit or hardening review.
---

# `landrop` Security Audit Runbook

Follow these steps to verify `landrop`'s LAN security invariants.

## 1. Automated Security & Fuzz Checks

Run the security unit tests, race detector, and filename sanitizer fuzzer:

```bash
go test -race -v ./internal/security/... ./internal/transfer/... ./internal/server/...
go test -fuzz=FuzzSanitizeFilename -fuzztime=15s ./internal/security
```

If `govulncheck` or `golangci-lint` is installed, run them too:

```bash
govulncheck ./...
golangci-lint run
```

## 2. Invariant Code Inspection

Verify each invariant directly in the codebase (do not assume from memory):

1. **Filesystem confinement (`internal/transfer/sink.go`):**
   - Writes go strictly through `os.Root`.
   - Incoming bodies are wrapped in `io.LimitReader` enforcing per-file (`--max-size`) and total (`--max-total`) caps while streaming.
   - Aborted or oversized uploads always remove their temporary file.
   - Filename collision resolution is serialized under a mutex so concurrent uploads never overwrite each other unless `--overwrite` is enabled.
2. **Outbound directory traversal (`internal/transfer/source.go`):**
   - Symlinks are rejected/skipped by default.
   - Dotfiles and dot-directories are excluded unless `--include-hidden` is true.
3. **Authentication & CSRF (`internal/server/middleware.go`, `internal/security/`):**
   - Tokens use `crypto/rand` (≥ 128 bits) and `subtle.ConstantTimeCompare`.
   - `GET /?t=<token>` sets `HttpOnly; SameSite=Strict; Path=/` and redirects `302 /`.
   - All `POST` and `DELETE` endpoints verify a custom header (`X-Landrop-CSRF` or `X-Landrop-Token`).
   - PIN checks enforce per-IP rate limiting and temporary lockout after repeated failures.
4. **Browser XSS & Header Hardening (`internal/server/`, `internal/web/static/`):**
   - Responses set strict `Content-Security-Policy` (no external origins), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
   - `/api/preview/{id}` only serves safe raster MIME types with `Content-Security-Policy: sandbox` (never `.svg` or `.html`).
   - Download handlers set `Content-Disposition: attachment`.
   - `internal/web/static/app.js` uses `textContent` / DOM APIs rather than unsanitized `innerHTML` for filenames and text snippets.

## 3. Report Findings

Summarize pass/fail for each check with clickable file/line links for any issue found, categorized by severity (Critical / High / Medium / Low).
