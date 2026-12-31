package transfer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dea1j/landrop/internal/security"
)

const (
	maxCollisionAttempts = 10_000
	tempNameRandomBytes  = 8
)

var (
	// ErrFileTooLarge indicates an incoming upload exceeded MaxFileSize while streaming.
	ErrFileTooLarge = errors.New("file exceeds maximum allowed size")
	// ErrTotalQuotaExceeded indicates an incoming upload exceeded MaxTotalBytes while streaming.
	ErrTotalQuotaExceeded = errors.New("session storage quota exceeded")
	// ErrCollisionExhausted indicates no free collision filename could be allocated.
	ErrCollisionExhausted = errors.New("exhausted filename collision attempts")
	// ErrInvalidSavedName indicates an invalid or unsafe filename lookup inside Sink.
	ErrInvalidSavedName = errors.New("invalid file name")
	// ErrSinkClosed indicates an operation was attempted after Sink.Close.
	ErrSinkClosed = errors.New("sink is closed")
)

// SinkOptions configures an os.Root-confined atomic file receiver.
type SinkOptions struct {
	Dir           string
	MaxFileSize   int64
	MaxTotalBytes int64
	Overwrite     bool
}

// SavedFile describes a successfully persisted incoming file.
type SavedFile struct {
	Name         string
	OriginalName string
	Size         int64
	SHA256       string
	Overwritten  bool
	Previewable  bool
}

// Sink receives streamed files into an os.Root-confined directory using atomic temp-file writes,
// streaming SHA-256 hashing, concurrent-safe collision resolution, and strict quota enforcement.
type Sink struct {
	rootMu        sync.RWMutex
	root          *os.Root
	dir           string
	maxFileSize   int64
	maxTotalBytes int64
	overwrite     bool

	publishMu sync.Mutex
	usedBytes atomic.Int64
}

// NewSink opens an os.Root handle on opts.Dir and prepares atomic reception.
func NewSink(opts SinkOptions) (*Sink, error) {
	if opts.Dir == "" {
		return nil, fmt.Errorf("sink directory must not be empty")
	}
	root, err := os.OpenRoot(opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("open sink root %q: %w", opts.Dir, err)
	}
	return &Sink{
		root:          root,
		dir:           opts.Dir,
		maxFileSize:   opts.MaxFileSize,
		maxTotalBytes: opts.MaxTotalBytes,
		overwrite:     opts.Overwrite,
	}, nil
}

// Dir returns the host path backing this Sink.
func (s *Sink) Dir() string {
	return s.dir
}

// UsedBytes returns the total bytes currently reserved/committed through this Sink.
func (s *Sink) UsedBytes() int64 {
	return s.usedBytes.Load()
}

// Save streams r into a hidden temporary file inside os.Root, computes SHA-256 on the fly,
// enforces per-file and total session quotas in O(1) memory, and atomically publishes it.
// On any error or cancellation, the temporary file is deleted and reserved quota is refunded.
func (s *Sink) Save(ctx context.Context, rawFilename string, r io.Reader) (SavedFile, error) {
	s.rootMu.RLock()
	defer s.rootMu.RUnlock()
	if s.root == nil {
		return SavedFile{}, ErrSinkClosed
	}

	sanitized := security.SanitizeFilename(rawFilename)

	tmpName, tmpFile, err := s.createTempFileLocked()
	if err != nil {
		return SavedFile{}, err
	}

	var (
		written  int64
		reserved int64
		closed   bool
		kept     bool
	)

	cleanup := func() {
		if !closed {
			closed = true
			closeBestEffort(tmpFile)
		}
		if !kept {
			if reserved > 0 {
				s.usedBytes.Add(-reserved)
				reserved = 0
			}
			removeBestEffort(s.root, tmpName)
		}
	}
	defer cleanup()

	hasher := sha256.New()
	buf := make([]byte, copyBufferSize)
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return SavedFile{}, ctxErr
		}

		n, readErr := r.Read(buf)
		if n > 0 {
			chunk := int64(n)
			if s.maxFileSize > 0 && written+chunk > s.maxFileSize {
				return SavedFile{}, fmt.Errorf("%w (limit %d bytes)", ErrFileTooLarge, s.maxFileSize)
			}
			if !s.tryReserveTotal(chunk) {
				return SavedFile{}, fmt.Errorf("%w (limit %d bytes)", ErrTotalQuotaExceeded, s.maxTotalBytes)
			}
			reserved += chunk

			if _, writeErr := tmpFile.Write(buf[:n]); writeErr != nil {
				return SavedFile{}, fmt.Errorf("write temp file: %w", writeErr)
			}
			if _, hashErr := hasher.Write(buf[:n]); hashErr != nil {
				return SavedFile{}, fmt.Errorf("hash temp file: %w", hashErr)
			}
			written += chunk
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return SavedFile{}, fmt.Errorf("read upload stream: %w", readErr)
		}
	}

	if syncErr := tmpFile.Sync(); syncErr != nil {
		return SavedFile{}, fmt.Errorf("sync temp file: %w", syncErr)
	}
	if closeErr := tmpFile.Close(); closeErr != nil {
		closed = true
		return SavedFile{}, fmt.Errorf("close temp file: %w", closeErr)
	}
	closed = true

	finalName, overwritten, replacedSize, pubErr := s.publishAtomic(tmpName, sanitized)
	if pubErr != nil {
		return SavedFile{}, pubErr
	}
	kept = true
	if overwritten && replacedSize > 0 {
		s.refundQuota(replacedSize)
	}

	return SavedFile{
		Name:         finalName,
		OriginalName: sanitized,
		Size:         written,
		SHA256:       hex.EncodeToString(hasher.Sum(nil)),
		Overwritten:  overwritten,
		Previewable:  IsPreviewableExt(finalName),
	}, nil
}

// SaveText saves a text snippet as a timestamped .txt file through the same os.Root Save pipeline.
func (s *Sink) SaveText(ctx context.Context, text string, now time.Time) (SavedFile, error) {
	if now.IsZero() {
		now = time.Now()
	}
	name := fmt.Sprintf("text-%s.txt", now.UTC().Format("20060102-150405"))
	return s.Save(ctx, name, strings.NewReader(text))
}

// Open opens a previously saved file strictly through os.Root.
func (s *Sink) Open(name string) (*os.File, error) {
	if err := validateSinkFilename(name); err != nil {
		return nil, err
	}
	s.rootMu.RLock()
	defer s.rootMu.RUnlock()
	if s.root == nil {
		return nil, ErrSinkClosed
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open saved file %q: %w", name, err)
	}
	return f, nil
}

// Delete removes a saved file strictly through os.Root and refunds its size from the session quota.
func (s *Sink) Delete(name string) (int64, error) {
	if err := validateSinkFilename(name); err != nil {
		return 0, err
	}

	s.rootMu.RLock()
	defer s.rootMu.RUnlock()
	if s.root == nil {
		return 0, ErrSinkClosed
	}

	s.publishMu.Lock()
	defer s.publishMu.Unlock()

	info, err := s.root.Lstat(name)
	if err != nil {
		return 0, fmt.Errorf("stat saved file %q: %w", name, err)
	}
	size := info.Size()
	if rmErr := s.root.Remove(name); rmErr != nil {
		return 0, fmt.Errorf("remove saved file %q: %w", name, rmErr)
	}
	s.refundQuota(size)
	return size, nil
}

// Close closes the underlying os.Root directory descriptor after active operations finish.
func (s *Sink) Close() error {
	s.rootMu.Lock()
	defer s.rootMu.Unlock()
	if s.root == nil {
		return nil
	}
	err := s.root.Close()
	s.root = nil
	return err
}

func (s *Sink) createTempFileLocked() (string, *os.File, error) {
	var raw [tempNameRandomBytes]byte
	for range 8 {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", nil, fmt.Errorf("generate temp filename: %w", err)
		}
		name := ".landrop-" + hex.EncodeToString(raw[:]) + ".tmp"
		f, err := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return name, f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", nil, fmt.Errorf("create temp file: %w", err)
		}
	}
	return "", nil, fmt.Errorf("create temp file: failed after retries")
}

func (s *Sink) publishAtomic(tmpName, baseName string) (finalName string, overwritten bool, replacedSize int64, err error) {
	s.publishMu.Lock()
	defer s.publishMu.Unlock()

	if s.overwrite {
		if info, statErr := s.root.Lstat(baseName); statErr == nil {
			overwritten = true
			if info.Mode().IsRegular() {
				replacedSize = info.Size()
			}
		}
		if renErr := s.root.Rename(tmpName, baseName); renErr != nil {
			return "", false, 0, fmt.Errorf("rename %q -> %q: %w", tmpName, baseName, renErr)
		}
		return baseName, overwritten, replacedSize, nil
	}

	for i := range maxCollisionAttempts {
		candidate := baseName
		if i > 0 {
			candidate = security.CollisionName(baseName, i)
		}

		linkErr := s.root.Link(tmpName, candidate)
		if linkErr == nil {
			if rmErr := s.root.Remove(tmpName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return candidate, false, 0, fmt.Errorf("remove temp link %q: %w", tmpName, rmErr)
			}
			return candidate, false, 0, nil
		}
		if errors.Is(linkErr, os.ErrExist) {
			continue
		}
		if errors.Is(linkErr, errors.ErrUnsupported) {
			// Fallback for filesystems without hardlink support (serialized under publishMu).
			if _, statErr := s.root.Lstat(candidate); statErr == nil {
				continue
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return "", false, 0, fmt.Errorf("lstat %q: %w", candidate, statErr)
			}
			if renErr := s.root.Rename(tmpName, candidate); renErr != nil {
				return "", false, 0, fmt.Errorf("rename %q -> %q: %w", tmpName, candidate, renErr)
			}
			return candidate, false, 0, nil
		}
		return "", false, 0, fmt.Errorf("link %q -> %q: %w", tmpName, candidate, linkErr)
	}

	return "", false, 0, ErrCollisionExhausted
}

func (s *Sink) tryReserveTotal(delta int64) bool {
	if s.maxTotalBytes <= 0 {
		s.usedBytes.Add(delta)
		return true
	}
	for {
		cur := s.usedBytes.Load()
		if cur+delta > s.maxTotalBytes {
			return false
		}
		if s.usedBytes.CompareAndSwap(cur, cur+delta) {
			return true
		}
	}
}

func (s *Sink) refundQuota(delta int64) {
	if delta <= 0 {
		return
	}
	for {
		cur := s.usedBytes.Load()
		next := max(cur-delta, 0)
		if s.usedBytes.CompareAndSwap(cur, next) {
			return
		}
	}
}

func validateSinkFilename(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%w: %q", ErrInvalidSavedName, name)
	}
	return nil
}

func closeBestEffort(c io.Closer) {
	if err := c.Close(); err != nil {
		return
	}
}

func removeBestEffort(root *os.Root, name string) {
	if err := root.Remove(name); err != nil {
		return
	}
}
