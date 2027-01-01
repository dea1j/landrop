// Package server implements landrop's hardened LAN HTTP server, auth/PIN/CSRF
// middleware stack, streaming transfer handlers, SSE room feed, smart --once
// completion, and pause-on-transfer idle shutdown.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dea1j/landrop/internal/security"
	"github.com/dea1j/landrop/internal/transfer"
)

// Mode identifies the active landrop operating mode.
type Mode string

const (
	// ModeSend serves outbound files and directories.
	ModeSend Mode = "send"
	// ModeReceive accepts incoming file uploads and text snippets.
	ModeReceive Mode = "receive"
	// ModeRoom runs a live two-way LAN dropzone backed by SSE.
	ModeRoom Mode = "room"
)

const (
	defaultReadHeaderTimeout = 10 * time.Second
	defaultHTTPIdleTimeout   = 60 * time.Second
	defaultMaxHeaderBytes    = 64 << 10 // 64 KiB
	defaultShutdownGrace     = 5 * time.Second
	defaultSSEHeartbeat      = 15 * time.Second
	defaultMaxTextSize       = 1 << 20 // 1 MiB
	maxPINBodyBytes          = 1024
	sessionCookieName        = "landrop_session"
	tokenHeaderName          = "X-Landrop-Token" //nolint:gosec // HTTP header name, not a credential.
	pinHeaderName            = "X-Landrop-PIN"
	csrfHeaderName           = "X-Landrop-CSRF"
	filenameHeaderName       = "X-Filename"
	batchFinalHeaderName     = "X-Batch-Final"
)

// ErrIdleTimeout is returned by Serve when the server shuts down due to inactivity.
var ErrIdleTimeout = errors.New("server shut down due to idle timeout")

// Hooks receives non-blocking lifecycle and transfer notifications from Server.
type Hooks struct {
	OnDownload        func(filename string, size int64, clientIP string)
	OnArchiveDownload func(archiveName string, bytes int64, clientIP string)
	OnUpload          func(saved transfer.SavedFile, clientIP string)
	OnText            func(text string, saved *transfer.SavedFile, clientIP string)
	OnRoomEvent       func(ev transfer.RoomEvent, clientIP string)
	OnError           func(contextMsg string, err error)
}

// Config configures a landrop HTTP Server instance.
type Config struct {
	Mode          Mode
	Auth          *security.Authenticator
	RateLimiter   *security.RateLimiter
	PINLimiter    *security.PINLimiter
	Source        *transfer.Source
	Sink          *transfer.Sink
	Room          *transfer.Room
	StaticFS      fs.FS
	Once          bool
	SaveText      bool
	MaxTextSize   int64
	IdleTimeout   time.Duration
	ShutdownGrace time.Duration
	SSEHeartbeat  time.Duration
	Hooks         Hooks
}

type stopReason int

const (
	stopNone stopReason = iota
	stopContext
	stopOnce
	stopIdleTimeout
)

// Server wraps the configured HTTP mux, security middleware, and lifecycle timers.
type Server struct {
	mode          Mode
	auth          *security.Authenticator
	rateLimiter   *security.RateLimiter
	pinLimiter    *security.PINLimiter
	source        *transfer.Source
	sink          *transfer.Sink
	room          *transfer.Room
	staticFS      fs.FS
	once          bool
	saveText      bool
	maxTextSize   int64
	idleTimeout   time.Duration
	shutdownGrace time.Duration
	sseHeartbeat  time.Duration
	hooks         Hooks

	handler http.Handler

	activeTransfers atomic.Int64
	lastActivity    atomic.Int64

	stopMu          sync.Mutex
	stopReason      stopReason
	stopCh          chan struct{}
	stopOnce        sync.Once
	streamDone      chan struct{}
	closeStreamOnce sync.Once
}

// New validates cfg and constructs a ready-to-serve Server.
func New(cfg Config) (*Server, error) {
	if cfg.Auth == nil {
		return nil, errors.New("server config requires Auth")
	}

	switch cfg.Mode {
	case ModeSend:
		if cfg.Source == nil {
			return nil, errors.New("send mode requires transfer.Source")
		}
	case ModeReceive:
		if cfg.Sink == nil {
			return nil, errors.New("receive mode requires transfer.Sink")
		}
	case ModeRoom:
		if cfg.Room == nil {
			return nil, errors.New("room mode requires transfer.Room")
		}
	default:
		return nil, fmt.Errorf("unsupported server mode %q", cfg.Mode)
	}

	if cfg.RateLimiter == nil {
		cfg.RateLimiter = security.NewRateLimiter(security.RateLimiterConfig{})
	}
	if cfg.PINLimiter == nil {
		cfg.PINLimiter = security.NewPINLimiter(security.PINLimiterConfig{})
	}
	if cfg.MaxTextSize <= 0 {
		cfg.MaxTextSize = defaultMaxTextSize
	}
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = defaultShutdownGrace
	}
	if cfg.SSEHeartbeat <= 0 {
		cfg.SSEHeartbeat = defaultSSEHeartbeat
	}

	s := &Server{
		mode:          cfg.Mode,
		auth:          cfg.Auth,
		rateLimiter:   cfg.RateLimiter,
		pinLimiter:    cfg.PINLimiter,
		source:        cfg.Source,
		sink:          cfg.Sink,
		room:          cfg.Room,
		staticFS:      cfg.StaticFS,
		once:          cfg.Once,
		saveText:      cfg.SaveText,
		maxTextSize:   cfg.MaxTextSize,
		idleTimeout:   cfg.IdleTimeout,
		shutdownGrace: cfg.ShutdownGrace,
		sseHeartbeat:  cfg.SSEHeartbeat,
		hooks:         cfg.Hooks,
		stopCh:        make(chan struct{}),
		streamDone:    make(chan struct{}),
	}
	s.touchActivity()
	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the root http.Handler (useful for httptest integration tests).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ActiveTransfers returns the number of currently streaming uploads or downloads.
func (s *Server) ActiveTransfers() int64 {
	return s.activeTransfers.Load()
}

// Serve runs the hardened HTTP server on ln until ctx is canceled, --once completes,
// or IdleTimeout elapses with no active transfers.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		IdleTimeout:       defaultHTTPIdleTimeout,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	var monitorDone chan struct{}
	if s.idleTimeout > 0 {
		monitorDone = make(chan struct{})
		go s.runIdleMonitor(monitorDone)
	}

	var serveErr error
	select {
	case err := <-serveErrCh:
		serveErr = err
	case <-ctx.Done():
		s.requestStop(stopContext)
	case <-s.stopCh:
	}

	// Terminate SSE connections immediately so Shutdown can drain active transfers cleanly.
	s.closeStreams()
	if monitorDone != nil {
		close(monitorDone)
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.shutdownGrace)
	shutdownErr := httpSrv.Shutdown(shutdownCtx)
	cancel()

	if serveErr == nil {
		serveErr = <-serveErrCh
	}

	if serveErr != nil {
		return fmt.Errorf("http serve: %w", serveErr)
	}
	if shutdownErr != nil && !errors.Is(shutdownErr, context.DeadlineExceeded) {
		return fmt.Errorf("http shutdown: %w", shutdownErr)
	}

	if s.getStopReason() == stopIdleTimeout {
		return ErrIdleTimeout
	}
	return nil
}

func (s *Server) runIdleMonitor(done <-chan struct{}) {
	interval := min(s.idleTimeout/4, time.Second)
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			if s.activeTransfers.Load() > 0 {
				s.touchActivity()
				continue
			}
			last := time.Unix(0, s.lastActivity.Load())
			if time.Since(last) >= s.idleTimeout {
				s.requestStop(stopIdleTimeout)
				return
			}
		}
	}
}

func (s *Server) touchActivity() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *Server) beginTransfer() {
	s.activeTransfers.Add(1)
	s.touchActivity()
}

func (s *Server) endTransfer() {
	s.activeTransfers.Add(-1)
	s.touchActivity()
}

func (s *Server) triggerOnce() {
	if !s.once {
		return
	}
	// Trigger asynchronously so the current HTTP response flushes before Shutdown runs.
	go s.requestStop(stopOnce)
}

func (s *Server) requestStop(reason stopReason) {
	s.stopOnce.Do(func() {
		s.stopMu.Lock()
		s.stopReason = reason
		s.stopMu.Unlock()
		close(s.stopCh)
	})
}

func (s *Server) closeStreams() {
	s.closeStreamOnce.Do(func() {
		close(s.streamDone)
	})
}

func (s *Server) getStopReason() stopReason {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	return s.stopReason
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Auth status & PIN verification (require valid token/cookie, do not require prior PIN).
	mux.Handle("GET /api/auth/status", s.requireAuth(false, http.HandlerFunc(s.handleAuthStatus)))
	mux.Handle("POST /api/auth/pin", s.requireAuth(false, s.requireCSRF(http.HandlerFunc(s.handleVerifyPIN))))

	// Mode info endpoint (requires full auth + PIN).
	mux.Handle("GET /api/info", s.requireAuth(true, http.HandlerFunc(s.handleInfo)))

	switch s.mode {
	case ModeSend:
		mux.Handle("GET /api/files/{id}", s.requireAuth(true, http.HandlerFunc(s.handleSendFile)))
		mux.Handle("GET /api/preview/{id}", s.requireAuth(true, http.HandlerFunc(s.handleSendPreview)))
		mux.Handle("GET /api/download-all", s.requireAuth(true, http.HandlerFunc(s.handleSendDownloadAll)))
	case ModeReceive:
		mux.Handle("POST /api/upload", s.requireAuth(true, s.requireCSRF(http.HandlerFunc(s.handleReceiveUpload))))
		mux.Handle("POST /api/text", s.requireAuth(true, s.requireCSRF(http.HandlerFunc(s.handleReceiveText))))
	case ModeRoom:
		mux.Handle("GET /api/room/events", s.requireAuth(true, http.HandlerFunc(s.handleRoomEvents)))
		mux.Handle("GET /api/room/items", s.requireAuth(true, http.HandlerFunc(s.handleRoomList)))
		mux.Handle("POST /api/room/items/text", s.requireAuth(true, s.requireCSRF(http.HandlerFunc(s.handleRoomAddText))))
		mux.Handle("POST /api/room/items/file", s.requireAuth(true, s.requireCSRF(http.HandlerFunc(s.handleRoomAddFile))))
		mux.Handle("DELETE /api/room/items/{id}", s.requireAuth(true, s.requireCSRF(http.HandlerFunc(s.handleRoomDelete))))
		mux.Handle("GET /api/room/files/{id}", s.requireAuth(true, http.HandlerFunc(s.handleRoomFile)))
		mux.Handle("GET /api/room/preview/{id}", s.requireAuth(true, http.HandlerFunc(s.handleRoomPreview)))
	}

	// Root UI & static assets (token query upgrade happens before cookie check).
	mux.Handle("GET /", s.handleTokenUpgrade(s.requireAuth(false, http.HandlerFunc(s.handleStatic))))

	var h http.Handler = mux
	h = s.rateLimitMiddleware(h)
	h = s.activityMiddleware(h)
	h = securityHeadersMiddleware(h)
	h = s.recoverMiddleware(h)
	return h
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if s.staticFS == nil {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		writeResponseString(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>landrop</title></head><body><h1>landrop</h1></body></html>")
		return
	}

	fileServer := http.FileServerFS(s.staticFS)
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		w.Header().Set("Cache-Control", "no-store")
	}
	fileServer.ServeHTTP(w, r)
}

func (s *Server) notifyError(ctxMsg string, err error) {
	if s.hooks.OnError != nil {
		s.hooks.OnError(ctxMsg, err)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return
	}
}

func writeErrorJSON(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeResponseString(w http.ResponseWriter, body string) {
	if _, err := w.Write([]byte(body)); err != nil {
		return
	}
}

func setAttachmentDisposition(w http.ResponseWriter, filename string) {
	safeASCII := asciiFallbackFilename(filename)
	encoded := url.PathEscape(filename)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", safeASCII, encoded))
}

func asciiFallbackFilename(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for i := range len(name) {
		ch := name[i]
		if ch >= 0x20 && ch <= 0x7e && ch != '"' && ch != '\\' && ch != ';' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return security.DefaultFilename
	}
	return b.String()
}

func retryAfterSeconds(d time.Duration) int {
	secs := int((d + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

func decodeHeaderFilename(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get(filenameHeaderName))
	if raw == "" {
		return security.DefaultFilename
	}
	if unescaped, err := url.PathUnescape(raw); err == nil {
		return unescaped
	}
	return raw
}

func isBatchFinal(r *http.Request) bool {
	val := strings.TrimSpace(strings.ToLower(r.Header.Get(batchFinalHeaderName)))
	if val == "" {
		return true
	}
	return val == "true" || val == "1" || val == "yes"
}

func formatRetryAfter(d time.Duration) string {
	return strconv.Itoa(retryAfterSeconds(d))
}
