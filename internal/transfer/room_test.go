package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRoomEphemeralLifecycleSeedAndSSE(t *testing.T) {
	t.Parallel()

	seedDir := t.TempDir()
	seedPath := filepath.Join(seedDir, "welcome.txt")
	if err := os.WriteFile(seedPath, []byte("from host"), 0o600); err != nil {
		t.Fatalf("write seed file: %v", err)
	}

	room, err := NewRoom(RoomOptions{
		InitialPaths:  []string{seedPath},
		MaxItems:      3,
		MaxTextSize:   64,
		MaxFileSize:   1024,
		MaxTotalBytes: 4096,
	})
	if err != nil {
		t.Fatalf("NewRoom() err = %v", err)
	}
	if !room.IsEphemeral() {
		t.Fatal("expected ephemeral room when Dir is empty")
	}
	ephemeralDir := room.Dir()

	// Verify 0700 permissions on ephemeral temp dir (Unix).
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(ephemeralDir)
		if statErr != nil {
			t.Fatalf("stat ephemeral dir: %v", statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Fatalf("ephemeral dir perm = %o, want 0700", perm)
		}
	}

	// Verify seeded item exists and is readable.
	initial := room.List()
	if len(initial) != 1 || !initial[0].Seeded || initial[0].Filename != "welcome.txt" {
		t.Fatalf("unexpected initial room items: %+v", initial)
	}
	sf, _, err := room.OpenFile(initial[0].ID)
	if err != nil {
		t.Fatalf("OpenFile(seeded) err = %v", err)
	}
	seedData, readErr := io.ReadAll(sf)
	closeErr := sf.Close()
	if readErr != nil || closeErr != nil || string(seedData) != "from host" {
		t.Fatalf("seeded read = (%q, read=%v, close=%v)", seedData, readErr, closeErr)
	}

	// Subscribe two SSE clients and verify broadcast fan-out.
	ch1, unsub1 := room.Subscribe()
	defer unsub1()
	ch2, unsub2 := room.Subscribe()
	defer unsub2()

	textItem, err := room.AddText("https://example.com")
	if err != nil {
		t.Fatalf("AddText() err = %v", err)
	}
	for idx, ch := range []<-chan RoomEvent{ch1, ch2} {
		select {
		case ev := <-ch:
			if ev.Type != "item_added" || ev.Item == nil || ev.Item.ID != textItem.ID {
				t.Fatalf("sub %d unexpected event: %+v", idx, ev)
			}
		case <-time.After(time.Second):
			t.Fatalf("sub %d timed out waiting for item_added", idx)
		}
	}

	// Upload a file into the room (reaches MaxItems=3).
	fileItem, err := room.AddFile(context.Background(), "clip.txt", strings.NewReader("room upload"))
	if err != nil {
		t.Fatalf("AddFile() err = %v", err)
	}
	<-ch1
	<-ch2

	// 4th item must fail with ErrRoomFull.
	if _, fullErr := room.AddText("overflow"); !errors.Is(fullErr, ErrRoomFull) {
		t.Fatalf("4th AddText err = %v, want ErrRoomFull", fullErr)
	}
	// Empty & oversized text checks.
	if _, emptyErr := room.AddText("   "); !errors.Is(emptyErr, ErrEmptyText) {
		t.Fatalf("empty AddText err = %v, want ErrEmptyText", emptyErr)
	}
	if _, bigErr := room.AddText(strings.Repeat("z", 65)); !errors.Is(bigErr, ErrTextTooLarge) {
		t.Fatalf("oversized AddText err = %v, want ErrTextTooLarge", bigErr)
	}

	// Deleting a seeded item removes it from the feed WITHOUT deleting the host file on disk!
	if delErr := room.Delete(initial[0].ID); delErr != nil {
		t.Fatalf("Delete(seeded) err = %v", delErr)
	}
	if _, statErr := os.Stat(seedPath); statErr != nil {
		t.Fatalf("host seeded file was unexpectedly removed: %v", statErr)
	}
	ev := <-ch1
	if ev.Type != "item_deleted" || ev.ItemID != initial[0].ID {
		t.Fatalf("unexpected delete event: %+v", ev)
	}
	<-ch2

	// Deleting an uploaded item removes its file from the room storage directory.
	if delErr := room.Delete(fileItem.ID); delErr != nil {
		t.Fatalf("Delete(uploaded) err = %v", delErr)
	}
	if f, _, openErr := room.OpenFile(fileItem.ID); !errors.Is(openErr, ErrItemNotFound) {
		if f != nil {
			if closeFileErr := f.Close(); closeFileErr != nil {
				t.Errorf("close unexpected file: %v", closeFileErr)
			}
		}
		t.Fatalf("OpenFile after delete err = %v, want ErrItemNotFound", openErr)
	}

	// Close deletes the ephemeral temp directory automatically.
	if closeRoomErr := room.Close(); closeRoomErr != nil {
		t.Fatalf("room.Close() err = %v", closeRoomErr)
	}
	if _, statErr := os.Stat(ephemeralDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ephemeral room dir still exists after Close(): err=%v", statErr)
	}
}

func TestRoomConcurrentOperationsRace(t *testing.T) {
	t.Parallel()

	room, err := NewRoom(RoomOptions{MaxItems: 200, MaxTextSize: 1024})
	if err != nil {
		t.Fatalf("NewRoom() err = %v", err)
	}
	defer func() {
		if closeErr := room.Close(); closeErr != nil {
			t.Errorf("room.Close(): %v", closeErr)
		}
	}()

	// Intentionally slow subscriber (never drains) to prove non-blocking broadcast.
	_, unsubSlow := room.Subscribe()
	defer unsubSlow()

	var wg sync.WaitGroup
	for g := range 10 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 10 {
				if i%2 == 0 {
					item, addErr := room.AddText(fmt.Sprintf("msg-%d-%d", id, i))
					if addErr != nil {
						t.Errorf("AddText err: %v", addErr)
						return
					}
					if i%4 == 0 {
						if delErr := room.Delete(item.ID); delErr != nil {
							t.Errorf("Delete text err: %v", delErr)
						}
					}
				} else {
					_, addErr := room.AddFile(context.Background(), "shared.txt", strings.NewReader("abc"))
					if addErr != nil {
						t.Errorf("AddFile err: %v", addErr)
						return
					}
				}
				_ = room.List()
			}
		}(g)
	}
	wg.Wait()
}
