package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type recordingRunner struct {
	sendCalled    bool
	receiveCalled bool
	roomCalled    bool
	sendOpts      SendOptions
	receiveOpts   ReceiveOptions
	roomOpts      RoomOptions
	err           error
}

func (r *recordingRunner) RunSend(_ context.Context, opts SendOptions, _ *Reporter) error {
	r.sendCalled = true
	r.sendOpts = opts
	return r.err
}

func (r *recordingRunner) RunReceive(_ context.Context, opts ReceiveOptions, _ *Reporter) error {
	r.receiveCalled = true
	r.receiveOpts = opts
	return r.err
}

func (r *recordingRunner) RunRoom(_ context.Context, opts RoomOptions, _ *Reporter) error {
	r.roomCalled = true
	r.roomOpts = opts
	return r.err
}

func TestParseByteSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw     string
		want    int64
		wantErr bool
	}{
		{raw: "0", want: 0},
		{raw: "1024", want: 1024},
		{raw: "5GiB", want: 5 << 30},
		{raw: "10GiB", want: 10 << 30},
		{raw: "1MiB", want: 1 << 20},
		{raw: "500MB", want: 500_000_000},
		{raw: "1.5GiB", want: (3 << 30) / 2},
		{raw: " 256k ", want: 256 << 10},
		{raw: "", wantErr: true},
		{raw: "-5MB", wantErr: true},
		{raw: "GiB", wantErr: true},
		{raw: "abc", wantErr: true},
		{raw: "9999999999TiB", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			got, err := ParseByteSize(tc.raw)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidByteSize) {
					t.Fatalf("ParseByteSize(%q) err = %v, want ErrInvalidByteSize", tc.raw, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseByteSize(%q) unexpected err: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("ParseByteSize(%q) = %d, want %d", tc.raw, got, tc.want)
			}
		})
	}
}

func TestExecuteCLISurface(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	sampleFile := filepath.Join(tmpDir, "demo.txt")
	if err := os.WriteFile(sampleFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write sample file: %v", err)
	}

	t.Run("bare landrop prints help and exits 0", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		err := ExecuteWithRunner(context.Background(), nil, &out, &errOut, &recordingRunner{})
		if err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		if !strings.Contains(out.String(), "Available Commands:") {
			t.Fatalf("expected help output, got %q", out.String())
		}
	})

	t.Run("shorthand existing path routes to send", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		rec := &recordingRunner{}
		err := ExecuteWithRunner(context.Background(), []string{sampleFile, "--once", "--pin"}, &out, &errOut, rec)
		if err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		if !rec.sendCalled {
			t.Fatal("expected send runner to be called")
		}
		if len(rec.sendOpts.Paths) != 1 || rec.sendOpts.Paths[0] != sampleFile {
			t.Fatalf("Paths = %v, want [%s]", rec.sendOpts.Paths, sampleFile)
		}
		if !rec.sendOpts.Once {
			t.Fatal("Once = false, want true")
		}
		if !rec.sendOpts.Global.PINEnabled || rec.sendOpts.Global.PIN != "auto" {
			t.Fatalf("PIN = (%v, %q), want (true, \"auto\")", rec.sendOpts.Global.PINEnabled, rec.sendOpts.Global.PIN)
		}
		if rec.sendOpts.Global.PortExplicit {
			t.Fatal("PortExplicit = true, want false")
		}
	})

	t.Run("unknown command typo returns ExitUsage", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		err := ExecuteWithRunner(context.Background(), []string{"sent"}, &out, &errOut, &recordingRunner{})
		if ExitCode(err) != ExitUsage {
			t.Fatalf("ExitCode(%v) = %d, want %d", err, ExitCode(err), ExitUsage)
		}
	})

	t.Run("receive defaults and explicit flags", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		rec := &recordingRunner{}
		err := ExecuteWithRunner(context.Background(), []string{
			"receive", tmpDir, "--port", "9090", "--overwrite", "--save-text", "--max-size", "2GiB", "--timeout", "15m",
		}, &out, &errOut, rec)
		if err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		if !rec.receiveCalled {
			t.Fatal("expected receive runner to be called")
		}
		if rec.receiveOpts.Dir != tmpDir {
			t.Fatalf("Dir = %q, want %q", rec.receiveOpts.Dir, tmpDir)
		}
		if !rec.receiveOpts.Global.PortExplicit || rec.receiveOpts.Global.Port != 9090 {
			t.Fatalf("Port = (%v, %d), want (true, 9090)", rec.receiveOpts.Global.PortExplicit, rec.receiveOpts.Global.Port)
		}
		if rec.receiveOpts.MaxSize != 2<<30 {
			t.Fatalf("MaxSize = %d, want %d", rec.receiveOpts.MaxSize, int64(2<<30))
		}
		if rec.receiveOpts.Global.Timeout != 15*time.Minute {
			t.Fatalf("Timeout = %v, want 15m", rec.receiveOpts.Global.Timeout)
		}
		if !rec.receiveOpts.Overwrite || !rec.receiveOpts.SaveText {
			t.Fatal("expected Overwrite and SaveText to be true")
		}
	})

	t.Run("room defaults match locked spec", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		rec := &recordingRunner{}
		err := ExecuteWithRunner(context.Background(), []string{"room", sampleFile, "--open"}, &out, &errOut, rec)
		if err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		if !rec.roomCalled {
			t.Fatal("expected room runner to be called")
		}
		if rec.roomOpts.MaxItems != 200 {
			t.Fatalf("MaxItems = %d, want 200", rec.roomOpts.MaxItems)
		}
		if rec.roomOpts.MaxTextSize != 1<<20 {
			t.Fatalf("MaxTextSize = %d, want 1MiB", rec.roomOpts.MaxTextSize)
		}
		if rec.roomOpts.MaxTotal != 10<<30 {
			t.Fatalf("MaxTotal = %d, want 10GiB", rec.roomOpts.MaxTotal)
		}
		if !rec.roomOpts.OpenBrowser {
			t.Fatal("OpenBrowser = false, want true")
		}
	})

	t.Run("version --json outputs valid JSON", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		err := ExecuteWithRunner(context.Background(), []string{"version", "--json"}, &out, &errOut, &recordingRunner{})
		if err != nil {
			t.Fatalf("Execute() error = %v", err)
		}
		var payload map[string]string
		if unmarshalErr := json.Unmarshal(out.Bytes(), &payload); unmarshalErr != nil {
			t.Fatalf("invalid version JSON %q: %v", out.String(), unmarshalErr)
		}
		if payload["version"] == "" || payload["go_version"] == "" {
			t.Fatalf("incomplete version JSON payload: %v", payload)
		}
	})

	t.Run("invalid port returns ExitUsage", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		err := ExecuteWithRunner(context.Background(), []string{"room", "--port", "70000"}, &out, &errOut, &recordingRunner{})
		if ExitCode(err) != ExitUsage {
			t.Fatalf("ExitCode(%v) = %d, want %d", err, ExitCode(err), ExitUsage)
		}
	})
}

func TestReporterJSONAndHuman(t *testing.T) {
	t.Parallel()

	t.Run("JSON mode emits clean NDJSON without QR banner noise", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		rep := NewReporter(&out, &errOut, true, false)
		rep.PrintBanner(SessionBanner{
			Mode:         "room",
			LANURL:       "http://192.168.1.42:8080/?t=tok",
			LocalhostURL: "http://127.0.0.1:8080/?t=tok",
			PIN:          "123456",
			QR:           "███\n",
		})

		var ev Event
		if err := json.Unmarshal(out.Bytes(), &ev); err != nil {
			t.Fatalf("invalid NDJSON line %q: %v", out.String(), err)
		}
		if ev.Type != "ready" {
			t.Fatalf("event type = %q, want ready", ev.Type)
		}
		if ev.Data["url"] != "http://192.168.1.42:8080/?t=tok" {
			t.Fatalf("url = %v", ev.Data["url"])
		}
	})

	t.Run("quiet mode prints bare URL only", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		rep := NewReporter(&out, &errOut, false, true)
		rep.PrintBanner(SessionBanner{
			Mode:   "send",
			LANURL: "http://192.168.1.42:8080/?t=tok",
			QR:     "███\n",
		})
		if got := strings.TrimSpace(out.String()); got != "http://192.168.1.42:8080/?t=tok" {
			t.Fatalf("quiet output = %q, want bare URL", got)
		}
	})
}
