package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// Event represents a single NDJSON log record emitted when --json is enabled.
type Event struct {
	Type      string         `json:"type"`
	Timestamp string         `json:"timestamp"`
	Message   string         `json:"message,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// SessionBanner holds startup session details displayed to the terminal or serialized in --json mode.
type SessionBanner struct {
	Mode         string
	LANURL       string
	LocalhostURL string
	PIN          string
	QR           string
	FallbackPort bool
}

// Reporter formats CLI output cleanly for human terminals, --quiet scripting, and --json NDJSON streams.
type Reporter struct {
	mu     sync.Mutex
	out    io.Writer
	errOut io.Writer
	json   bool
	quiet  bool
	now    func() time.Time
}

// NewReporter constructs a thread-safe Reporter writing to out and errOut.
func NewReporter(out, errOut io.Writer, jsonMode, quiet bool) *Reporter {
	return &Reporter{
		out:    out,
		errOut: errOut,
		json:   jsonMode,
		quiet:  quiet,
		now:    time.Now,
	}
}

// Emit writes a structured event (NDJSON in --json mode, concise line otherwise).
func (r *Reporter) Emit(eventType, message string, data map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.json {
		r.writeJSONLocked(Event{
			Type:      eventType,
			Timestamp: r.now().UTC().Format(time.RFC3339),
			Message:   message,
			Data:      data,
		})
		return
	}
	if r.quiet {
		return
	}
	if message != "" {
		writeBestEffort(r.out, "%s\n", message)
	}
}

// EmitError writes an error event (NDJSON on stdout in --json mode, stderr otherwise).
func (r *Reporter) EmitError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.json {
		r.writeJSONLocked(Event{
			Type:      "error",
			Timestamp: r.now().UTC().Format(time.RFC3339),
			Message:   err.Error(),
		})
		return
	}
	writeBestEffort(r.errOut, "error: %v\n", err)
}

// PrintBanner renders the startup URL, optional PIN, and QR code.
func (r *Reporter) PrintBanner(b SessionBanner) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.json {
		data := map[string]any{
			"mode":          b.Mode,
			"url":           b.LANURL,
			"pin_required":  b.PIN != "",
			"fallback_port": b.FallbackPort,
		}
		if b.LocalhostURL != "" {
			data["localhost_url"] = b.LocalhostURL
		}
		if b.PIN != "" {
			data["pin"] = b.PIN
		}
		r.writeJSONLocked(Event{
			Type:      "ready",
			Timestamp: r.now().UTC().Format(time.RFC3339),
			Message:   fmt.Sprintf("landrop %s ready", b.Mode),
			Data:      data,
		})
		return
	}

	if r.quiet {
		writeBestEffort(r.out, "%s\n", b.LANURL)
		return
	}

	writeBestEffort(r.out, "landrop (%s)\n", b.Mode)
	writeBestEffort(r.out, "  LAN URL:   %s\n", b.LANURL)
	if b.LocalhostURL != "" {
		writeBestEffort(r.out, "  Local URL: %s\n", b.LocalhostURL)
	}
	if b.PIN != "" {
		writeBestEffort(r.out, "  PIN:       %s\n", b.PIN)
	}
	if b.FallbackPort {
		writeBestEffort(r.out, "  Note:      port 8080 was busy; bound an automatic free port\n")
	}
	if b.QR != "" {
		writeBestEffort(r.out, "\n%s", b.QR)
	}
	writeBestEffort(r.out, "Press Ctrl+C to stop.\n")
}

func (r *Reporter) writeJSONLocked(ev Event) {
	enc := json.NewEncoder(r.out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return
	}
}

func writeBestEffort(w io.Writer, format string, args ...any) {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return
	}
}
