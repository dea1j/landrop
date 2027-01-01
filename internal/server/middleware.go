package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/dea1j/landrop/internal/security"
)

const defaultCSP = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.notifyError("http handler panic", fmt.Errorf("%v", rec))
				writeErrorJSON(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", defaultCSP)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) activityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.touchActivity()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.rateLimiter.Allow(r.RemoteAddr) {
			w.Header().Set("Retry-After", "1")
			writeErrorJSON(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleTokenUpgrade intercepts GET /?t=<token>, verifies the ephemeral token in
// constant time, sets an HttpOnly SameSite=Strict session cookie, and issues 302 /
// so the secret token does not persist in browser URLs or history.
func (s *Server) handleTokenUpgrade(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.URL.Query().Has("t") {
			token := r.URL.Query().Get("t")
			if !s.auth.VerifyToken(token) {
				writeErrorJSON(w, http.StatusUnauthorized, "invalid session token")
				return
			}

			cookieVal, err := s.auth.IssueCookie(false)
			if err != nil {
				s.notifyError("issue session cookie", err)
				writeErrorJSON(w, http.StatusInternalServerError, "failed to create session")
				return
			}
			s.setSessionCookie(w, cookieVal)
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAuth verifies either the signed session cookie or X-Landrop-Token header.
// When requirePIN is true and PIN gating is enabled, it also requires either a
// PIN-verified cookie or a valid X-Landrop-PIN header checked via atomic PINLimiter.Attempt.
func (s *Server) requireAuth(requirePIN bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authed, pinOK := s.authenticateRequest(r)
		if !authed {
			writeErrorJSON(w, http.StatusUnauthorized, "authentication required")
			return
		}

		if requirePIN && s.auth.PINRequired() && !pinOK {
			// Support non-interactive CLI/curl clients passing X-Landrop-PIN alongside X-Landrop-Token.
			if headerPIN := r.Header.Get(pinHeaderName); headerPIN != "" {
				res := s.pinLimiter.Attempt(r.RemoteAddr, func() bool {
					return s.auth.VerifyPIN(headerPIN)
				})
				if !res.Allowed || res.Locked {
					w.Header().Set("Retry-After", formatRetryAfter(res.RetryAfter))
					writeJSON(w, http.StatusTooManyRequests, map[string]any{
						"error":               "too many failed PIN attempts",
						"retry_after_seconds": retryAfterSeconds(res.RetryAfter),
					})
					return
				}
				if !res.Verified {
					writeErrorJSON(w, http.StatusUnauthorized, "invalid PIN")
					return
				}
				pinOK = true
			}
		}

		if requirePIN && s.auth.PINRequired() && !pinOK {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":        "PIN verification required",
				"pin_required": true,
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

// requireCSRF blocks cross-site simple requests on state-mutating endpoints by
// requiring either X-Landrop-CSRF: 1 or a valid X-Landrop-Token header.
func (s *Server) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(csrfHeaderName) == "1" {
			next.ServeHTTP(w, r)
			return
		}
		if tok := r.Header.Get(tokenHeaderName); tok != "" && s.auth.VerifyToken(tok) {
			next.ServeHTTP(w, r)
			return
		}
		writeErrorJSON(w, http.StatusForbidden, "missing CSRF header")
	})
}

func (s *Server) authenticateRequest(r *http.Request) (authenticated bool, pinVerified bool) {
	if tok := r.Header.Get(tokenHeaderName); tok != "" {
		if s.auth.VerifyToken(tok) {
			return true, !s.auth.PINRequired()
		}
		return false, false
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false, false
	}
	return s.auth.VerifyCookie(cookie.Value)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, val string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // LAN HTTP transport omits Secure by design; HttpOnly and SameSite=Strict are enforced.
		Name:     sessionCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	authed, pinOK := s.authenticateRequest(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": authed,
		"pin_required":  s.auth.PINRequired(),
		"pin_verified":  pinOK,
		"mode":          s.mode,
	})
}

func (s *Server) handleVerifyPIN(w http.ResponseWriter, r *http.Request) {
	if !s.auth.PINRequired() {
		writeJSON(w, http.StatusOK, map[string]any{"verified": true})
		return
	}

	var req struct {
		PIN string `json:"pin"`
	}
	body := io.LimitReader(r.Body, maxPINBodyBytes)
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "invalid PIN request body")
		return
	}

	res := s.pinLimiter.Attempt(r.RemoteAddr, func() bool {
		return s.auth.VerifyPIN(req.PIN)
	})
	if !res.Allowed || res.Locked {
		w.Header().Set("Retry-After", formatRetryAfter(res.RetryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":               "too many failed PIN attempts",
			"retry_after_seconds": retryAfterSeconds(res.RetryAfter),
		})
		return
	}
	if !res.Verified {
		writeErrorJSON(w, http.StatusUnauthorized, "invalid PIN")
		return
	}

	cookieVal, err := s.auth.IssueCookie(true)
	if err != nil {
		s.notifyError("issue verified session cookie", err)
		writeErrorJSON(w, http.StatusInternalServerError, "failed to update session")
		return
	}
	s.setSessionCookie(w, cookieVal)
	writeJSON(w, http.StatusOK, map[string]any{"verified": true})
}

func clientIP(r *http.Request) string {
	return security.NormalizeClientIP(r.RemoteAddr)
}
