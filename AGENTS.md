# AGENTS.md — `landrop` Project Rules

`landrop` (`github.com/dea1j/landrop`, MIT) is a production-grade, single-binary local Wi-Fi file, folder, and text transfer CLI written in **Go 1.26**.

## Toolchain & Verification Commands

- **Go binary:** Ensure Go 1.26+ is used (`/usr/local/go/bin/go` if not on `PATH`).
- **Standard quality gate:** Run `make check` before finishing any feature or fix:
  - `go test -race -count=1 ./...`
  - `go vet ./...`
  - `staticcheck ./...` (and `golangci-lint run` when installed)
- **Fuzz check:** `go test -fuzz=FuzzSanitizeFilename -fuzztime=10s ./internal/security`
- **Build:** `make build`

## Architecture Boundaries

- **Minimal dependencies:** Keep `go.mod` strictly limited to the Go standard library, `github.com/spf13/cobra`, and `rsc.io/qr`. Do not add third-party HTTP routers, WebSocket libraries, or frontend build toolchains without explicit approval.
- **Zero HTTP coupling in core packages:** `internal/security`, `internal/transfer`, `internal/netinfo`, and `internal/qrterm` must not import `net/http` (except stdlib helpers only where strictly required for `http.ServeContent` in `internal/server`). Keep domain logic cleanly unit-testable without sockets.
- **100% offline embedded Web UI:** `internal/web/static/` must use vanilla HTML/CSS/JS and system fonts only—zero external CDN links, fonts, analytics, or build steps.

## Non-Negotiable Security Invariants

1. **Kernel-scoped file writes (`os.Root`):** All incoming file writes (`receive` and `room`) must operate through `os.OpenRoot`, write atomically to a hidden temp file inside the root, enforce `--max-size` / `--max-total` via `io.LimitReader` *while streaming* (O(1) RAM), clean up partial files on abort, and resolve collisions safely (`photo (1).jpg`) unless `--overwrite` is explicitly enabled.
2. **Hardened filename sanitization:** Strip path separators, NUL/control bytes, Unicode bidi spoofing (`U+202E`, etc.), leading dots, and Windows reserved device names; enforce ≤ 255 UTF-8 bytes preserving extensions.
3. **Outbound safety (`send`):** Skip dotfiles (`.DS_Store`, `.git`, `.env`, etc.) unless `--include-hidden` is set, and never follow symlinks by default.
4. **Auth, PIN & CSRF:**
   - Generate 128-bit tokens with `crypto/rand`; always compare tokens and PINs with `crypto/subtle.ConstantTimeCompare`.
   - Upgrade `GET /?t=<token>` to an `HttpOnly; SameSite=Strict; Path=/` cookie via `302 /` so tokens do not linger in browser URLs.
   - Require a non-simple custom header (`X-Landrop-CSRF: 1` or `X-Landrop-Token`) on all `POST`/`DELETE` routes.
   - Protect PIN verification with per-IP rate limiting and lockout.
5. **No stored XSS on previews or downloads:**
   - `/api/preview/{id}` may only serve allowlisted raster images (`image/png`, `image/jpeg`, `image/webp`, `image/gif`, `image/avif`) with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`. Never serve `.svg` or `.html` inline.
   - All download routes must set `Content-Disposition: attachment; filename*=UTF-8''...`.
6. **Hardened `http.Server` & lifecycle:** Set `ReadHeaderTimeout`, `IdleTimeout`, and `MaxHeaderBytes`. Pause the idle shutdown timer while any transfer stream is actively in flight. Delete ephemeral `room` `0700` temp directories on exit.

## Code Quality & CLI Conventions

- Wrap errors with context using `%w`; never silently discard errors (especially on `Close()` for write handles).
- Write table-driven tests and exercise concurrent paths under `-race`.
- Preserve stable CLI exit codes: `0` (ok), `1` (runtime error), `2` (usage/flag error), `3` (idle timeout).
- Keep `--json` NDJSON event output machine-parseable (no human banner noise on `stdout` in `--json` mode).
