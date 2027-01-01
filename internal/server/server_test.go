package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dea1j/landrop/internal/security"
	"github.com/dea1j/landrop/internal/transfer"
)

func TestAuthTokenUpgradePINGateCSRFAndHeaders(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	sink, err := transfer.NewSink(transfer.SinkOptions{Dir: tmpDir})
	if err != nil {
		t.Fatalf("NewSink(): %v", err)
	}
	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Errorf("sink.Close(): %v", closeErr)
		}
	}()

	auth, err := security.NewAuthenticator("test-token-128bit-secret", "246810")
	if err != nil {
		t.Fatalf("NewAuthenticator(): %v", err)
	}

	srv, err := New(Config{
		Mode: ModeReceive,
		Auth: auth,
		Sink: sink,
		PINLimiter: security.NewPINLimiter(security.PINLimiterConfig{
			MaxFailures:     5,
			LockoutDuration: 30 * time.Second,
		}),
	})
	if err != nil {
		t.Fatalf("server.New(): %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated request returns 401 and strict security headers.
	resp := mustDoReq(t, ts.Client(), http.MethodGet, ts.URL+"/api/info", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /api/info status = %d, want 401", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header: %q", resp.Header.Get("X-Content-Type-Options"))
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options DENY: %q", resp.Header.Get("X-Frame-Options"))
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: %q", resp.Header.Get("Referrer-Policy"))
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("unexpected CSP: %q", resp.Header.Get("Content-Security-Policy"))
	}
	closeBody(t, resp)

	// 2. Invalid query token returns 401.
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	badTokResp := mustDoReq(t, noRedirectClient, http.MethodGet, ts.URL+"/?t=wrong", nil, nil)
	if badTokResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token status = %d, want 401", badTokResp.StatusCode)
	}
	closeBody(t, badTokResp)

	// 3. Valid query token upgrades to HttpOnly SameSite=Strict cookie + 302 /.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New(): %v", err)
	}
	browserClient := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	upgradeResp := mustDoReq(t, browserClient, http.MethodGet, ts.URL+"/?t="+auth.Token(), nil, nil)
	if upgradeResp.StatusCode != http.StatusFound || upgradeResp.Header.Get("Location") != "/" {
		t.Fatalf("upgrade response = (%d, %q), want (302, \"/\")", upgradeResp.StatusCode, upgradeResp.Header.Get("Location"))
	}
	cookies := upgradeResp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected session cookie: %+v", cookies)
	}
	closeBody(t, upgradeResp)

	// 4. Before PIN unlock: / and /api/auth/status work, /api/info returns 403.
	rootResp := mustDoReq(t, browserClient, http.MethodGet, ts.URL+"/", nil, nil)
	if rootResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / with cookie status = %d, want 200", rootResp.StatusCode)
	}
	closeBody(t, rootResp)

	infoLocked := mustDoReq(t, browserClient, http.MethodGet, ts.URL+"/api/info", nil, nil)
	if infoLocked.StatusCode != http.StatusForbidden {
		t.Fatalf("GET /api/info before PIN status = %d, want 403", infoLocked.StatusCode)
	}
	closeBody(t, infoLocked)

	// 5. POST /api/auth/pin without CSRF header is rejected (403).
	noCSRF := mustDoReq(t, browserClient, http.MethodPost, ts.URL+"/api/auth/pin", strings.NewReader(`{"pin":"246810"}`), map[string]string{
		"Content-Type": "application/json",
	})
	if noCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /api/auth/pin without CSRF status = %d, want 403", noCSRF.StatusCode)
	}
	closeBody(t, noCSRF)

	// 6. Valid PIN unlocks session cookie and grants access to /api/info.
	pinOK := mustDoReq(t, browserClient, http.MethodPost, ts.URL+"/api/auth/pin", strings.NewReader(`{"pin":"246810"}`), map[string]string{
		"Content-Type": "application/json",
		csrfHeaderName: "1",
	})
	if pinOK.StatusCode != http.StatusOK {
		t.Fatalf("valid PIN status = %d, want 200", pinOK.StatusCode)
	}
	closeBody(t, pinOK)

	infoUnlocked := mustDoReq(t, browserClient, http.MethodGet, ts.URL+"/api/info", nil, nil)
	if infoUnlocked.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/info after PIN status = %d, want 200", infoUnlocked.StatusCode)
	}
	closeBody(t, infoUnlocked)

	// 7. Header-based curl flow (X-Landrop-Token + X-Landrop-PIN) and 5-failure lockout.
	for i := range 5 {
		badPin := mustDoReq(t, ts.Client(), http.MethodGet, ts.URL+"/api/info", nil, map[string]string{
			tokenHeaderName: auth.Token(),
			pinHeaderName:   "000000",
		})
		want := http.StatusUnauthorized
		if i == 4 {
			want = http.StatusTooManyRequests
		}
		if badPin.StatusCode != want {
			t.Fatalf("wrong PIN attempt %d status = %d, want %d", i+1, badPin.StatusCode, want)
		}
		if i == 4 && badPin.Header.Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on PIN lockout")
		}
		closeBody(t, badPin)
	}
}

func TestSendModeRangeResumeZipPreviewAndSmartOnce(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	shareDir := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(shareDir, 0o750); err != nil {
		t.Fatalf("mkdir shareDir: %v", err)
	}

	txtContent := []byte("0123456789abcdefghij")
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d}
	fakePNG := []byte("<html><script>alert(1)</script></html>")
	svgBytes := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)

	writeTestFile(t, filepath.Join(shareDir, "notes.txt"), txtContent)
	writeTestFile(t, filepath.Join(shareDir, "pic.png"), pngBytes)
	writeTestFile(t, filepath.Join(shareDir, "evil.png"), fakePNG)
	writeTestFile(t, filepath.Join(shareDir, "icon.svg"), svgBytes)
	writeTestFile(t, filepath.Join(shareDir, ".env"), []byte("SECRET=1"))

	src, err := transfer.NewSource([]string{shareDir}, transfer.SourceOptions{})
	if err != nil {
		t.Fatalf("NewSource(): %v", err)
	}
	defer func() {
		if closeErr := src.Close(); closeErr != nil {
			t.Errorf("src.Close(): %v", closeErr)
		}
	}()

	auth, err := security.NewRandomAuthenticator(false, "")
	if err != nil {
		t.Fatalf("NewRandomAuthenticator(): %v", err)
	}

	srv, err := New(Config{
		Mode:   ModeSend,
		Auth:   auth,
		Source: src,
		Once:   true,
	})
	if err != nil {
		t.Fatalf("server.New(): %v", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, ln)
	}()

	baseURL := "http://" + ln.Addr().String()
	hdrs := map[string]string{tokenHeaderName: auth.Token()}
	client := &http.Client{Timeout: 5 * time.Second}

	// Inspect /api/info manifest.
	infoResp := mustDoReq(t, client, http.MethodGet, baseURL+"/api/info", nil, hdrs)
	if infoResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/info status = %d", infoResp.StatusCode)
	}
	var info struct {
		Files []fileInfoDTO `json:"files"`
	}
	if decErr := json.NewDecoder(infoResp.Body).Decode(&info); decErr != nil {
		t.Fatalf("decode /api/info: %v", decErr)
	}
	closeBody(t, infoResp)

	ids := make(map[string]string, len(info.Files))
	for _, f := range info.Files {
		ids[f.Name] = f.ID
	}
	if _, hiddenLeaked := ids[".env"]; hiddenLeaked {
		t.Fatal("hidden .env file leaked in /api/info")
	}

	// Preview checks: valid PNG gets CSP sandbox; disguised PNG and SVG get 415.
	pngPrev := mustDoReq(t, client, http.MethodGet, baseURL+"/api/preview/"+ids["pic.png"], nil, hdrs)
	if pngPrev.StatusCode != http.StatusOK || pngPrev.Header.Get("Content-Type") != "image/png" || pngPrev.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("valid PNG preview = (%d, %q, %q)", pngPrev.StatusCode, pngPrev.Header.Get("Content-Type"), pngPrev.Header.Get("Content-Security-Policy"))
	}
	closeBody(t, pngPrev)

	for _, unsafeName := range []string{"evil.png", "icon.svg"} {
		badPrev := mustDoReq(t, client, http.MethodGet, baseURL+"/api/preview/"+ids[unsafeName], nil, hdrs)
		if badPrev.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("unsafe preview %q status = %d, want 415", unsafeName, badPrev.StatusCode)
		}
		closeBody(t, badPrev)
	}

	// HEAD and tiny Safari-style Range probe (bytes=0-1) MUST NOT trigger --once shutdown!
	headResp := mustDoReq(t, client, http.MethodHead, baseURL+"/api/files/"+ids["notes.txt"], nil, hdrs)
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD file status = %d", headResp.StatusCode)
	}
	closeBody(t, headResp)

	probeResp := mustDoReq(t, client, http.MethodGet, baseURL+"/api/files/"+ids["notes.txt"], nil, map[string]string{
		tokenHeaderName: auth.Token(),
		"Range":         "bytes=0-1",
	})
	probeBody := readAllAndClose(t, probeResp)
	if probeResp.StatusCode != http.StatusPartialContent || string(probeBody) != "01" {
		t.Fatalf("Range probe = (%d, %q)", probeResp.StatusCode, probeBody)
	}

	// Server must still be alive after probe!
	select {
	case earlyErr := <-serveDone:
		t.Fatalf("server exited prematurely after HEAD/probe: %v", earlyErr)
	case <-time.After(80 * time.Millisecond):
	}

	// Final Range request (bytes=10-) completes download AND triggers --once shutdown!
	tailResp := mustDoReq(t, client, http.MethodGet, baseURL+"/api/files/"+ids["notes.txt"], nil, map[string]string{
		tokenHeaderName: auth.Token(),
		"Range":         "bytes=10-",
	})
	tailBody := readAllAndClose(t, tailResp)
	if tailResp.StatusCode != http.StatusPartialContent || string(tailBody) != "abcdefghij" {
		t.Fatalf("Range tail = (%d, %q)", tailResp.StatusCode, tailBody)
	}
	if !strings.HasPrefix(tailResp.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("missing attachment Content-Disposition: %q", tailResp.Header.Get("Content-Disposition"))
	}

	select {
	case serveErr := <-serveDone:
		if serveErr != nil {
			t.Fatalf("Serve() returned error after --once completion: %v", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for --once server shutdown")
	}
}

func TestSendDownloadAllZipStream(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a.txt"), []byte("alpha"))
	writeTestFile(t, filepath.Join(dir, "b.txt"), []byte("beta"))

	src, err := transfer.NewSource([]string{dir}, transfer.SourceOptions{})
	if err != nil {
		t.Fatalf("NewSource(): %v", err)
	}
	defer func() {
		if closeErr := src.Close(); closeErr != nil {
			t.Errorf("src.Close(): %v", closeErr)
		}
	}()

	auth, err := security.NewRandomAuthenticator(false, "")
	if err != nil {
		t.Fatalf("NewRandomAuthenticator(): %v", err)
	}
	srv, err := New(Config{Mode: ModeSend, Auth: auth, Source: src})
	if err != nil {
		t.Fatalf("server.New(): %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := mustDoReq(t, ts.Client(), http.MethodGet, ts.URL+"/api/download-all", nil, map[string]string{
		tokenHeaderName: auth.Token(),
	})
	zipData := readAllAndClose(t, resp)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("download-all = (%d, %q)", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		t.Fatalf("invalid zip response: %v", err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("zip entries = %d, want 2", len(zr.File))
	}
}

func TestReceiveModeBatchOnceQuotaUTF8AndSaveText(t *testing.T) {
	t.Parallel()

	destDir := t.TempDir()
	sink, err := transfer.NewSink(transfer.SinkOptions{
		Dir:         destDir,
		MaxFileSize: 64,
	})
	if err != nil {
		t.Fatalf("NewSink(): %v", err)
	}
	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Errorf("sink.Close(): %v", closeErr)
		}
	}()

	auth, err := security.NewRandomAuthenticator(false, "")
	if err != nil {
		t.Fatalf("NewRandomAuthenticator(): %v", err)
	}

	var (
		hookMu   sync.Mutex
		uploads  []transfer.SavedFile
		textDrop string
	)
	srv, err := New(Config{
		Mode:     ModeReceive,
		Auth:     auth,
		Sink:     sink,
		Once:     true,
		SaveText: true,
		Hooks: Hooks{
			OnUpload: func(saved transfer.SavedFile, _ string) {
				hookMu.Lock()
				uploads = append(uploads, saved)
				hookMu.Unlock()
			},
			OnText: func(text string, _ *transfer.SavedFile, _ string) {
				hookMu.Lock()
				textDrop = text
				hookMu.Unlock()
			},
		},
	})
	if err != nil {
		t.Fatalf("server.New(): %v", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, ln)
	}()

	baseURL := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}

	// Oversized file returns 413 and does NOT trigger --once.
	tooBig := mustDoReq(t, client, http.MethodPost, baseURL+"/api/upload", bytes.NewReader(bytes.Repeat([]byte("X"), 65)), map[string]string{
		tokenHeaderName:    auth.Token(),
		filenameHeaderName: "huge.bin",
	})
	if tooBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload status = %d, want 413", tooBig.StatusCode)
	}
	closeBody(t, tooBig)

	// Batch file 1 (X-Batch-Final: false) with UTF-8 filename succeeds and keeps server alive.
	body1 := []byte("hello utf8")
	resp1 := mustDoReq(t, client, http.MethodPost, baseURL+"/api/upload", bytes.NewReader(body1), map[string]string{
		tokenHeaderName:      auth.Token(),
		filenameHeaderName:   url.PathEscape("旅行.txt"),
		batchFinalHeaderName: "false",
	})
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("batch file 1 status = %d, want 201", resp1.StatusCode)
	}
	var res1 map[string]any
	if decErr := json.NewDecoder(resp1.Body).Decode(&res1); decErr != nil {
		t.Fatalf("decode upload 1: %v", decErr)
	}
	closeBody(t, resp1)

	sum1 := sha256.Sum256(body1)
	if res1["name"] != "旅行.txt" || res1["sha256"] != hex.EncodeToString(sum1[:]) {
		t.Fatalf("unexpected upload 1 response: %+v", res1)
	}

	// Batch file 2 (X-Batch-Final: true) succeeds and triggers --once shutdown.
	resp2 := mustDoReq(t, client, http.MethodPost, baseURL+"/api/upload", strings.NewReader("second"), map[string]string{
		tokenHeaderName:      auth.Token(),
		filenameHeaderName:   "two.txt",
		batchFinalHeaderName: "true",
	})
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("batch file 2 status = %d, want 201", resp2.StatusCode)
	}
	closeBody(t, resp2)

	select {
	case serveErr := <-serveDone:
		if serveErr != nil {
			t.Fatalf("Serve() error after receive --once: %v", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for receive --once shutdown")
	}

	// Also verify POST /api/text with SaveText via Handler() directly.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	txtResp := mustDoReq(t, ts.Client(), http.MethodPost, ts.URL+"/api/text", strings.NewReader(`{"text":"hello snippet"}`), map[string]string{
		tokenHeaderName: auth.Token(),
		"Content-Type":  "application/json",
	})
	if txtResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/text status = %d, want 201", txtResp.StatusCode)
	}
	closeBody(t, txtResp)

	hookMu.Lock()
	if len(uploads) != 2 || textDrop != "hello snippet" {
		t.Fatalf("hooks mismatch: uploads=%d text=%q", len(uploads), textDrop)
	}
	hookMu.Unlock()
}

func TestRoomModeSSEFanOutAndGracefulShutdown(t *testing.T) {
	t.Parallel()

	room, err := transfer.NewRoom(transfer.RoomOptions{MaxItems: 50, MaxTextSize: 1024})
	if err != nil {
		t.Fatalf("NewRoom(): %v", err)
	}
	defer func() {
		if closeErr := room.Close(); closeErr != nil {
			t.Errorf("room.Close(): %v", closeErr)
		}
	}()

	auth, err := security.NewRandomAuthenticator(false, "")
	if err != nil {
		t.Fatalf("NewRandomAuthenticator(): %v", err)
	}

	srv, err := New(Config{
		Mode:         ModeRoom,
		Auth:         auth,
		Room:         room,
		SSEHeartbeat: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("server.New(): %v", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, ln)
	}()

	baseURL := "http://" + ln.Addr().String()
	hdrs := map[string]string{tokenHeaderName: auth.Token()}

	// Open SSE stream client.
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/room/events", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	sseReq.Header.Set(tokenHeaderName, auth.Token())
	sseClient := &http.Client{}
	sseResp, err := sseClient.Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() {
		if closeErr := sseResp.Body.Close(); closeErr != nil {
			t.Errorf("close SSE response body: %v", closeErr)
		}
	}()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", sseResp.StatusCode)
	}

	scanner := bufio.NewScanner(sseResp.Body)
	linesCh := make(chan string, 32)
	go func() {
		for scanner.Scan() {
			linesCh <- scanner.Text()
		}
		close(linesCh)
	}()

	waitForSSELine(t, linesCh, ": connected")
	waitForSSELine(t, linesCh, ": ping")

	// Add text snippet and verify SSE broadcasts item_added.
	apiClient := &http.Client{Timeout: 5 * time.Second}
	addResp := mustDoReq(t, apiClient, http.MethodPost, baseURL+"/api/room/items/text", strings.NewReader(`{"text":"hello room"}`), map[string]string{
		tokenHeaderName: auth.Token(),
		"Content-Type":  "application/json",
	})
	if addResp.StatusCode != http.StatusCreated {
		t.Fatalf("room add text status = %d, want 201", addResp.StatusCode)
	}
	var added transfer.RoomItem
	if decErr := json.NewDecoder(addResp.Body).Decode(&added); decErr != nil {
		t.Fatalf("decode room item: %v", decErr)
	}
	closeBody(t, addResp)

	waitForSSELine(t, linesCh, "event: item_added")

	// Upload a file into the room, download it, then delete it.
	upResp := mustDoReq(t, apiClient, http.MethodPost, baseURL+"/api/room/items/file", strings.NewReader("room-file-data"), map[string]string{
		tokenHeaderName:    auth.Token(),
		filenameHeaderName: "note.txt",
	})
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("room upload status = %d, want 201", upResp.StatusCode)
	}
	var uploaded transfer.RoomItem
	if decErr := json.NewDecoder(upResp.Body).Decode(&uploaded); decErr != nil {
		t.Fatalf("decode room file item: %v", decErr)
	}
	closeBody(t, upResp)

	dlResp := mustDoReq(t, apiClient, http.MethodGet, baseURL+"/api/room/files/"+uploaded.ID, nil, hdrs)
	dlBody := readAllAndClose(t, dlResp)
	if dlResp.StatusCode != http.StatusOK || string(dlBody) != "room-file-data" {
		t.Fatalf("room download = (%d, %q)", dlResp.StatusCode, dlBody)
	}

	delResp := mustDoReq(t, apiClient, http.MethodDelete, baseURL+"/api/room/items/"+added.ID, nil, hdrs)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("room delete status = %d, want 200", delResp.StatusCode)
	}
	closeBody(t, delResp)

	waitForSSELine(t, linesCh, "event: item_deleted")

	// Canceling context must terminate SSE streams cleanly and return nil promptly.
	cancel()
	select {
	case serveErr := <-serveDone:
		if serveErr != nil {
			t.Fatalf("Serve() error on graceful cancel: %v", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve() hung waiting for SSE connection to close")
	}
}

func TestIdleTimeoutPausesDuringActiveTransfer(t *testing.T) {
	t.Parallel()

	destDir := t.TempDir()
	sink, err := transfer.NewSink(transfer.SinkOptions{Dir: destDir})
	if err != nil {
		t.Fatalf("NewSink(): %v", err)
	}
	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Errorf("sink.Close(): %v", closeErr)
		}
	}()

	auth, err := security.NewRandomAuthenticator(false, "")
	if err != nil {
		t.Fatalf("NewRandomAuthenticator(): %v", err)
	}

	srv, err := New(Config{
		Mode:        ModeReceive,
		Auth:        auth,
		Sink:        sink,
		IdleTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("server.New(): %v", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, ln)
	}()

	// Stream a slow upload lasting ~240ms (> 120ms IdleTimeout) via io.Pipe.
	pr, pw := io.Pipe()
	go func() {
		for range 6 {
			if _, writeErr := pw.Write([]byte("chunk-")); writeErr != nil {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		if closeErr := pw.Close(); closeErr != nil {
			return
		}
	}()

	baseURL := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	resp := mustDoReq(t, client, http.MethodPost, baseURL+"/api/upload", pr, map[string]string{
		tokenHeaderName:    auth.Token(),
		filenameHeaderName: "slow.bin",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("slow upload status = %d, want 201 (idle timer must pause during transfer)", resp.StatusCode)
	}
	closeBody(t, resp)

	// Once idle, server must exit with ErrIdleTimeout.
	select {
	case serveErr := <-serveDone:
		if !errors.Is(serveErr, ErrIdleTimeout) {
			t.Fatalf("Serve() err = %v, want ErrIdleTimeout", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for idle shutdown")
	}
}

func mustDoReq(t *testing.T, client *http.Client, method, rawURL string, body io.Reader, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, rawURL, body)
	if err != nil {
		t.Fatalf("NewRequestWithContext(%s %s): %v", method, rawURL, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do(%s %s): %v", method, rawURL, err)
	}
	return resp
}

func closeBody(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp == nil || resp.Body == nil {
		return
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Errorf("drain response body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Errorf("close response body: %v", err)
	}
}

func readAllAndClose(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	data, err := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("read/close body: read=%v close=%v", err, closeErr)
	}
	return data
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func waitForSSELine(t *testing.T, linesCh <-chan string, want string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case line, ok := <-linesCh:
			if !ok {
				t.Fatalf("SSE stream closed before receiving %q", want)
			}
			if line == want {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE line %q", want)
		}
	}
}

func TestParseContentRange(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw   string
		start int64
		end   int64
		total int64
		ok    bool
	}{
		{raw: "bytes 0-9/20", start: 0, end: 9, total: 20, ok: true},
		{raw: "bytes 10-19/20", start: 10, end: 19, total: 20, ok: true},
		{raw: "bytes */20", ok: false},
		{raw: "bytes 0-9/*", ok: false},
		{raw: "items 0-9/20", ok: false},
		{raw: "", ok: false},
	}

	for _, tc := range tests {
		t.Run(fmt.Sprintf("%q", tc.raw), func(t *testing.T) {
			t.Parallel()
			s, e, tot, ok := parseContentRange(tc.raw)
			if ok != tc.ok || s != tc.start || e != tc.end || tot != tc.total {
				t.Fatalf("parseContentRange(%q) = (%d,%d,%d,%v), want (%d,%d,%d,%v)", tc.raw, s, e, tot, ok, tc.start, tc.end, tc.total, tc.ok)
			}
		})
	}
}
