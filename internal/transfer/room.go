package transfer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultRoomMaxItems    = 200
	defaultRoomMaxTextSize = 1 << 20  // 1 MiB
	defaultRoomMaxFileSize = 5 << 30  // 5 GiB
	defaultRoomMaxTotal    = 10 << 30 // 10 GiB
	subscriberBufferSize   = 32
	roomItemIDBytes        = 8
)

var (
	// ErrRoomFull indicates the room reached its configured maximum item capacity.
	ErrRoomFull = errors.New("room item limit reached")
	// ErrEmptyText indicates a blank or whitespace-only text snippet was submitted.
	ErrEmptyText = errors.New("text snippet must not be empty")
	// ErrTextTooLarge indicates a text snippet exceeded the room's MaxTextSize limit.
	ErrTextTooLarge = errors.New("text snippet exceeds maximum size")
	// ErrItemNotFound indicates a requested room item ID does not exist.
	ErrItemNotFound = errors.New("room item not found")
	// ErrRoomClosed indicates an operation was attempted after Room.Close.
	ErrRoomClosed = errors.New("room is closed")
)

// RoomItemKind distinguishes text snippets from files in a Room feed.
type RoomItemKind string

const (
	// RoomItemText represents a shared text snippet.
	RoomItemText RoomItemKind = "text"
	// RoomItemFile represents a shared or uploaded file.
	RoomItemFile RoomItemKind = "file"
)

// RoomOptions configures a two-way Room session.
type RoomOptions struct {
	Dir           string
	InitialPaths  []string
	IncludeHidden bool
	Overwrite     bool
	MaxFileSize   int64
	MaxTotalBytes int64
	MaxItems      int
	MaxTextSize   int64
}

// RoomItem represents a single entry in the live room feed.
type RoomItem struct {
	ID          string       `json:"id"`
	Kind        RoomItemKind `json:"kind"`
	CreatedAt   time.Time    `json:"created_at"`
	Text        string       `json:"text,omitempty"`
	Filename    string       `json:"filename,omitempty"`
	Size        int64        `json:"size,omitempty"`
	SHA256      string       `json:"sha256,omitempty"`
	Previewable bool         `json:"previewable,omitempty"`
	Seeded      bool         `json:"seeded,omitempty"`

	sourceFileID string
}

// RoomEvent is broadcast to connected SSE subscribers when room state changes.
type RoomEvent struct {
	Type   string    `json:"type"`
	Item   *RoomItem `json:"item,omitempty"`
	ItemID string    `json:"item_id,omitempty"`
}

// Room manages a thread-safe bounded collection of shared text snippets and files,
// with non-blocking SSE event fan-out and automatic ephemeral temp-dir cleanup.
type Room struct {
	sink        *Sink
	seedSource  *Source
	dir         string
	ephemeral   bool
	maxItems    int
	maxTextSize int64

	mu          sync.RWMutex
	closed      bool
	items       []RoomItem // stored newest-first
	byID        map[string]int
	subscribers map[uint64]chan RoomEvent
	nextSubID   uint64
}

// NewRoom initializes a Room with either a persistent directory (opts.Dir) or a
// private 0700 ephemeral temp directory automatically deleted on Close().
func NewRoom(opts RoomOptions) (*Room, error) {
	if opts.MaxItems <= 0 {
		opts.MaxItems = defaultRoomMaxItems
	}
	if opts.MaxTextSize <= 0 {
		opts.MaxTextSize = defaultRoomMaxTextSize
	}
	if opts.MaxFileSize < 0 {
		opts.MaxFileSize = defaultRoomMaxFileSize
	}
	if opts.MaxTotalBytes < 0 {
		opts.MaxTotalBytes = defaultRoomMaxTotal
	}

	dir := opts.Dir
	ephemeral := false
	if dir == "" {
		tmpDir, err := os.MkdirTemp("", "landrop-room-*")
		if err != nil {
			return nil, fmt.Errorf("create ephemeral room dir: %w", err)
		}
		if chmodErr := os.Chmod(tmpDir, 0o700); chmodErr != nil {
			return nil, errors.Join(fmt.Errorf("chmod ephemeral room dir: %w", chmodErr), os.RemoveAll(tmpDir))
		}
		dir = tmpDir
		ephemeral = true
	}

	cleanupDir := ephemeral
	defer func() {
		if cleanupDir {
			if rmErr := os.RemoveAll(dir); rmErr != nil {
				return
			}
		}
	}()

	sink, err := NewSink(SinkOptions{
		Dir:           dir,
		MaxFileSize:   opts.MaxFileSize,
		MaxTotalBytes: opts.MaxTotalBytes,
		Overwrite:     opts.Overwrite,
	})
	if err != nil {
		return nil, err
	}

	var seedSource *Source
	if len(opts.InitialPaths) > 0 {
		src, srcErr := NewSource(opts.InitialPaths, SourceOptions{
			IncludeHidden: opts.IncludeHidden,
		})
		if srcErr != nil {
			return nil, errors.Join(srcErr, sink.Close())
		}
		seedSource = src
	}

	r := &Room{
		sink:        sink,
		seedSource:  seedSource,
		dir:         dir,
		ephemeral:   ephemeral,
		maxItems:    opts.MaxItems,
		maxTextSize: opts.MaxTextSize,
		byID:        make(map[string]int),
		subscribers: make(map[uint64]chan RoomEvent),
	}

	if seedSource != nil {
		seedFiles := seedSource.Files()
		if len(seedFiles) > r.maxItems {
			return nil, errors.Join(fmt.Errorf("%w: %d seeded files exceed room limit %d", ErrRoomFull, len(seedFiles), r.maxItems), seedSource.Close(), sink.Close())
		}
		now := time.Now().UTC()
		for _, sf := range seedFiles {
			id, idErr := newRoomItemID()
			if idErr != nil {
				return nil, errors.Join(idErr, seedSource.Close(), sink.Close())
			}
			item := RoomItem{
				ID:           id,
				Kind:         RoomItemFile,
				CreatedAt:    now,
				Filename:     sf.RelPath,
				Size:         sf.Size,
				Previewable:  sf.Previewable,
				Seeded:       true,
				sourceFileID: sf.ID,
			}
			r.prependLocked(item)
		}
	}

	cleanupDir = false
	return r, nil
}

// Dir returns the storage directory used for uploaded room files.
func (r *Room) Dir() string {
	return r.dir
}

// IsEphemeral reports whether the room's storage directory is temporary and deleted on Close().
func (r *Room) IsEphemeral() bool {
	return r.ephemeral
}

// List returns a snapshot of all room items ordered newest-first.
func (r *Room) List() []RoomItem {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]RoomItem, len(r.items))
	copy(out, r.items)
	return out
}

// Get returns a single room item by ID.
func (r *Room) Get(id string) (RoomItem, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	idx, ok := r.byID[id]
	if !ok {
		return RoomItem{}, false
	}
	return r.items[idx], true
}

// AddText adds a text snippet to the room feed and broadcasts item_added to subscribers.
func (r *Room) AddText(text string) (RoomItem, error) {
	if strings.TrimSpace(text) == "" {
		return RoomItem{}, ErrEmptyText
	}
	if int64(len(text)) > r.maxTextSize {
		return RoomItem{}, fmt.Errorf("%w (limit %d bytes)", ErrTextTooLarge, r.maxTextSize)
	}

	id, err := newRoomItemID()
	if err != nil {
		return RoomItem{}, err
	}

	item := RoomItem{
		ID:        id,
		Kind:      RoomItemText,
		CreatedAt: time.Now().UTC(),
		Text:      text,
		Size:      int64(len(text)),
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return RoomItem{}, ErrRoomClosed
	}
	if len(r.items) >= r.maxItems {
		r.mu.Unlock()
		return RoomItem{}, fmt.Errorf("%w (max %d items)", ErrRoomFull, r.maxItems)
	}
	r.prependLocked(item)
	itemCopy := item
	r.broadcastLocked(RoomEvent{Type: "item_added", Item: &itemCopy})
	r.mu.Unlock()

	return item, nil
}

// AddFile streams an uploaded file into the room's os.Root Sink and broadcasts item_added.
func (r *Room) AddFile(ctx context.Context, rawFilename string, body io.Reader) (RoomItem, error) {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return RoomItem{}, ErrRoomClosed
	}
	if len(r.items) >= r.maxItems {
		r.mu.RUnlock()
		return RoomItem{}, fmt.Errorf("%w (max %d items)", ErrRoomFull, r.maxItems)
	}
	r.mu.RUnlock()

	saved, err := r.sink.Save(ctx, rawFilename, body)
	if err != nil {
		return RoomItem{}, err
	}

	id, err := newRoomItemID()
	if err != nil {
		_, rmErr := r.sink.Delete(saved.Name)
		return RoomItem{}, errors.Join(err, rmErr)
	}

	item := RoomItem{
		ID:          id,
		Kind:        RoomItemFile,
		CreatedAt:   time.Now().UTC(),
		Filename:    saved.Name,
		Size:        saved.Size,
		SHA256:      saved.SHA256,
		Previewable: saved.Previewable,
		Seeded:      false,
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_, rmErr := r.sink.Delete(saved.Name)
		return RoomItem{}, errors.Join(ErrRoomClosed, rmErr)
	}
	if len(r.items) >= r.maxItems {
		r.mu.Unlock()
		_, rmErr := r.sink.Delete(saved.Name)
		return RoomItem{}, errors.Join(fmt.Errorf("%w (max %d items)", ErrRoomFull, r.maxItems), rmErr)
	}
	r.prependLocked(item)
	itemCopy := item
	r.broadcastLocked(RoomEvent{Type: "item_added", Item: &itemCopy})
	r.mu.Unlock()

	return item, nil
}

// OpenFile opens the underlying file for a RoomItem of kind RoomItemFile.
func (r *Room) OpenFile(id string) (*os.File, RoomItem, error) {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil, RoomItem{}, ErrRoomClosed
	}
	idx, ok := r.byID[id]
	if !ok {
		r.mu.RUnlock()
		return nil, RoomItem{}, ErrItemNotFound
	}
	item := r.items[idx]
	r.mu.RUnlock()

	if item.Kind != RoomItemFile {
		return nil, RoomItem{}, ErrFileNotFound
	}

	if item.Seeded && r.seedSource != nil {
		f, _, err := r.seedSource.OpenFile(item.sourceFileID)
		if err != nil {
			return nil, RoomItem{}, err
		}
		return f, item, nil
	}

	f, err := r.sink.Open(item.Filename)
	if err != nil {
		return nil, RoomItem{}, err
	}
	return f, item, nil
}

// Delete removes an item from the room feed and broadcasts item_deleted.
// Uploaded files are removed from the room's Sink (reclaiming storage quota).
// Host-seeded files are removed only from the feed and never deleted from disk.
func (r *Room) Delete(id string) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ErrRoomClosed
	}
	idx, ok := r.byID[id]
	if !ok {
		r.mu.Unlock()
		return ErrItemNotFound
	}
	item := r.items[idx]

	r.items = slices.Delete(r.items, idx, idx+1)
	r.rebuildIndexLocked()
	r.broadcastLocked(RoomEvent{Type: "item_deleted", ItemID: id})
	r.mu.Unlock()

	if item.Kind == RoomItemFile && !item.Seeded {
		if _, err := r.sink.Delete(item.Filename); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Subscribe registers a live event listener for SSE fan-out and returns a channel plus
// an idempotent unsubscribe callback.
func (r *Room) Subscribe() (<-chan RoomEvent, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()

	ch := make(chan RoomEvent, subscriberBufferSize)
	if r.closed {
		close(ch)
		return ch, func() {}
	}

	r.nextSubID++
	subID := r.nextSubID
	r.subscribers[subID] = ch

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			r.mu.Lock()
			if existing, ok := r.subscribers[subID]; ok {
				delete(r.subscribers, subID)
				close(existing)
			}
			r.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

// Close shuts down the room, closes all subscriber channels and underlying handles,
// and deletes the temporary storage directory when the room is ephemeral.
func (r *Room) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	for id, ch := range r.subscribers {
		delete(r.subscribers, id)
		close(ch)
	}
	r.mu.Unlock()

	var errs []error
	if r.sink != nil {
		if err := r.sink.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if r.seedSource != nil {
		if err := r.seedSource.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if r.ephemeral && r.dir != "" {
		if err := os.RemoveAll(r.dir); err != nil {
			errs = append(errs, fmt.Errorf("remove ephemeral room dir: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (r *Room) prependLocked(item RoomItem) {
	r.items = append([]RoomItem{item}, r.items...)
	r.rebuildIndexLocked()
}

func (r *Room) rebuildIndexLocked() {
	clear(r.byID)
	for i := range r.items {
		r.byID[r.items[i].ID] = i
	}
}

func (r *Room) broadcastLocked(ev RoomEvent) {
	for _, ch := range r.subscribers {
		select {
		case ch <- ev:
		default:
			// Drop event for stalled subscriber rather than blocking room operations.
		}
	}
}

func newRoomItemID() (string, error) {
	var raw [roomItemIDBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate room item ID: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}
