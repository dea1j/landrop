package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type failingReader struct {
	prefix []byte
	sent   bool
	err    error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, f.err
}

func TestSinkSaveSanitizeHashQuotasAndCleanup(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sink, err := NewSink(SinkOptions{
		Dir:           dir,
		MaxFileSize:   64,
		MaxTotalBytes: 100,
	})
	if err != nil {
		t.Fatalf("NewSink() err = %v", err)
	}
	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Errorf("sink.Close(): %v", closeErr)
		}
	}()

	payload := []byte("hello atomic os.Root world")
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	// Path traversal attempt must land sanitized inside dir.
	saved, err := sink.Save(context.Background(), "../../.bashrc", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Save() err = %v", err)
	}
	if saved.Name != "bashrc" {
		t.Fatalf("saved.Name = %q, want bashrc", saved.Name)
	}
	if saved.Size != int64(len(payload)) || saved.SHA256 != wantHash {
		t.Fatalf("saved = %+v, want size=%d sha256=%s", saved, len(payload), wantHash)
	}

	// Open strictly through os.Root and confirm contents.
	f, err := sink.Open("bashrc")
	if err != nil {
		t.Fatalf("sink.Open() err = %v", err)
	}
	gotBytes, readErr := io.ReadAll(f)
	closeErr := f.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read/close saved file: read=%v close=%v", readErr, closeErr)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("saved content = %q, want %q", gotBytes, payload)
	}

	// Per-file limit rejection leaves zero temp files and refunds quota.
	beforeUsed := sink.UsedBytes()
	_, err = sink.Save(context.Background(), "huge.bin", bytes.NewReader(bytes.Repeat([]byte("A"), 65)))
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("oversized Save() err = %v, want ErrFileTooLarge", err)
	}
	if sink.UsedBytes() != beforeUsed {
		t.Fatalf("UsedBytes after rejected upload = %d, want %d", sink.UsedBytes(), beforeUsed)
	}

	// Mid-stream reader failure cleans up temp file and refunds quota.
	_, err = sink.Save(context.Background(), "aborted.bin", &failingReader{
		prefix: []byte("partial-data"),
		err:    io.ErrUnexpectedEOF,
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("aborted Save() err = %v, want ErrUnexpectedEOF", err)
	}
	if sink.UsedBytes() != beforeUsed {
		t.Fatalf("UsedBytes after aborted upload = %d, want %d", sink.UsedBytes(), beforeUsed)
	}

	// Total session quota enforcement (already used 26, cap 100 -> 50 succeeds, next 50 fails).
	if _, saveErr := sink.Save(context.Background(), "part1.bin", bytes.NewReader(bytes.Repeat([]byte("1"), 50))); saveErr != nil {
		t.Fatalf("part1 Save() err = %v", saveErr)
	}
	if _, quotaErr := sink.Save(context.Background(), "part2.bin", bytes.NewReader(bytes.Repeat([]byte("2"), 50))); !errors.Is(quotaErr, ErrTotalQuotaExceeded) {
		t.Fatalf("part2 Save() err = %v, want ErrTotalQuotaExceeded", quotaErr)
	}

	// Confirm zero leftover .tmp files in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() err = %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("found leftover temp file %q", e.Name())
		}
	}

	// Delete reclaims quota so new upload fits.
	freed, err := sink.Delete("part1.bin")
	if err != nil || freed != 50 {
		t.Fatalf("Delete(part1.bin) = (%d, %v), want (50, nil)", freed, err)
	}
	if _, saveErr := sink.Save(context.Background(), "part2.bin", bytes.NewReader(bytes.Repeat([]byte("2"), 50))); saveErr != nil {
		t.Fatalf("part2 Save() after Delete err = %v", saveErr)
	}
}

func TestSinkConcurrentCollisionResolution(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sink, err := NewSink(SinkOptions{Dir: dir})
	if err != nil {
		t.Fatalf("NewSink() err = %v", err)
	}
	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Errorf("sink.Close(): %v", closeErr)
		}
	}()

	const workers = 20
	start := make(chan struct{})
	results := make([]SavedFile, workers)
	errs := make([]error, workers)

	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			body := fmt.Sprintf("payload-%02d", idx)
			results[idx], errs[idx] = sink.Save(context.Background(), "photo.jpg", strings.NewReader(body))
		}(i)
	}
	close(start)
	wg.Wait()

	names := make(map[string]struct{}, workers)
	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d Save() err = %v", i, errs[i])
		}
		if _, dup := names[results[i].Name]; dup {
			t.Fatalf("duplicate published filename %q under concurrent uploads", results[i].Name)
		}
		names[results[i].Name] = struct{}{}
	}
	if len(names) != workers {
		t.Fatalf("unique saved files = %d, want %d", len(names), workers)
	}
}

func TestSinkOverwriteAndSaveText(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sink, err := NewSink(SinkOptions{Dir: dir, Overwrite: true, MaxTotalBytes: 20})
	if err != nil {
		t.Fatalf("NewSink() err = %v", err)
	}
	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Errorf("sink.Close(): %v", closeErr)
		}
	}()

	first, err := sink.Save(context.Background(), "doc.txt", strings.NewReader("1234567890"))
	if err != nil || first.Overwritten {
		t.Fatalf("first Save = (%+v, %v)", first, err)
	}
	second, err := sink.Save(context.Background(), "doc.txt", strings.NewReader("abcdefghij"))
	if err != nil || !second.Overwritten || second.Name != "doc.txt" {
		t.Fatalf("second Save = (%+v, %v), want overwritten doc.txt", second, err)
	}
	// Quota must have refunded the replaced file's 10 bytes.
	if sink.UsedBytes() != 10 {
		t.Fatalf("UsedBytes after overwrite = %d, want 10", sink.UsedBytes())
	}

	ts := time.Date(2026, 12, 31, 13, 30, 0, 0, time.UTC)
	txtSaved, err := sink.SaveText(context.Background(), "hello", ts)
	if err != nil {
		t.Fatalf("SaveText() err = %v", err)
	}
	if txtSaved.Name != "text-20261231-133000.txt" {
		t.Fatalf("SaveText name = %q", txtSaved.Name)
	}
}
