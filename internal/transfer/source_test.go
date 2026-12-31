package transfer

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSourceDirectoryFilteringAndStreamingZip(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	shareDir := filepath.Join(dir, "photos")
	subDir := filepath.Join(shareDir, "day1")
	hiddenDir := filepath.Join(shareDir, ".git")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatalf("mkdir subDir: %v", err)
	}
	if err := os.MkdirAll(hiddenDir, 0o750); err != nil {
		t.Fatalf("mkdir hiddenDir: %v", err)
	}

	outsideFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, "notes.txt"), []byte("hello world"), 0o600); err != nil {
		t.Fatalf("write notes.txt: %v", err)
	}
	pngHeader := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00}
	if err := os.WriteFile(filepath.Join(subDir, "pic.png"), pngHeader, 0o600); err != nil {
		t.Fatalf("write pic.png: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, ".env"), []byte("KEY=1"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hiddenDir, "config"), []byte("[core]"), 0o600); err != nil {
		t.Fatalf("write .git/config: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(shareDir, "escape.txt")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	t.Run("default skips dotfiles and symlinks, selects Store for PNG and Deflate for TXT", func(t *testing.T) {
		t.Parallel()
		src, err := NewSource([]string{shareDir}, SourceOptions{})
		if err != nil {
			t.Fatalf("NewSource() err = %v", err)
		}
		defer func() {
			if closeErr := src.Close(); closeErr != nil {
				t.Errorf("src.Close(): %v", closeErr)
			}
		}()

		files := src.Files()
		if len(files) != 2 {
			t.Fatalf("len(files) = %d, want 2: %+v", len(files), files)
		}
		if src.SkippedHidden() != 2 {
			t.Fatalf("SkippedHidden = %d, want 2 (.env and .git)", src.SkippedHidden())
		}
		if src.SkippedSymlinks() != 1 {
			t.Fatalf("SkippedSymlinks = %d, want 1", src.SkippedSymlinks())
		}
		if src.ArchiveName() != "photos.zip" {
			t.Fatalf("ArchiveName = %q, want photos.zip", src.ArchiveName())
		}

		// Stream ZIP directly to buffer and inspect entries + compression methods.
		var buf bytes.Buffer
		n, err := src.WriteZip(context.Background(), &buf)
		if err != nil {
			t.Fatalf("WriteZip() err = %v", err)
		}
		if n != int64(buf.Len()) {
			t.Fatalf("WriteZip bytes = %d, buffer len = %d", n, buf.Len())
		}

		zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatalf("zip.NewReader() err = %v", err)
		}
		if len(zr.File) != 2 {
			t.Fatalf("zip entries = %d, want 2", len(zr.File))
		}

		seen := make(map[string]uint16, 2)
		for _, zf := range zr.File {
			seen[zf.Name] = zf.Method
			rc, openErr := zf.Open()
			if openErr != nil {
				t.Fatalf("open zip entry %q: %v", zf.Name, openErr)
			}
			content, readErr := io.ReadAll(rc)
			closeErr := rc.Close()
			if readErr != nil || closeErr != nil {
				t.Fatalf("read/close %q: read=%v close=%v", zf.Name, readErr, closeErr)
			}
			if zf.Name == "photos/notes.txt" && string(content) != "hello world" {
				t.Fatalf("notes.txt content = %q", content)
			}
		}

		if seen["photos/day1/pic.png"] != zip.Store {
			t.Fatalf("pic.png zip method = %d, want Store (%d)", seen["photos/day1/pic.png"], zip.Store)
		}
		if seen["photos/notes.txt"] != zip.Deflate {
			t.Fatalf("notes.txt zip method = %d, want Deflate (%d)", seen["photos/notes.txt"], zip.Deflate)
		}
	})

	t.Run("include-hidden includes dotfiles but still skips symlinks", func(t *testing.T) {
		t.Parallel()
		src, err := NewSource([]string{shareDir}, SourceOptions{IncludeHidden: true, ZipStore: true})
		if err != nil {
			t.Fatalf("NewSource(IncludeHidden) err = %v", err)
		}
		defer func() {
			if closeErr := src.Close(); closeErr != nil {
				t.Errorf("src.Close(): %v", closeErr)
			}
		}()

		if len(src.Files()) != 4 {
			t.Fatalf("len(files) = %d, want 4", len(src.Files()))
		}
		if src.SkippedSymlinks() != 1 {
			t.Fatalf("SkippedSymlinks = %d, want 1", src.SkippedSymlinks())
		}
	})

	t.Run("refuses top-level symlink", func(t *testing.T) {
		t.Parallel()
		linkPath := filepath.Join(dir, "top-link.txt")
		if err := os.Symlink(outsideFile, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		src, err := NewSource([]string{linkPath}, SourceOptions{})
		if !errors.Is(err, ErrSymlinkRefused) {
			if src != nil {
				if closeErr := src.Close(); closeErr != nil {
					t.Errorf("src.Close(): %v", closeErr)
				}
			}
			t.Fatalf("NewSource(symlink) err = %v, want ErrSymlinkRefused", err)
		}
	})
}

func TestSafePreviewMIME(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		filename string
		header   []byte
		wantMIME string
		wantOK   bool
	}{
		{
			name:     "valid PNG",
			filename: "photo.png",
			header:   []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0},
			wantMIME: "image/png",
			wantOK:   true,
		},
		{
			name:     "valid JPEG",
			filename: "IMG_001.JPG",
			header:   []byte{0xff, 0xd8, 0xff, 0xe0},
			wantMIME: "image/jpeg",
			wantOK:   true,
		},
		{
			name:     "valid WebP",
			filename: "sticker.webp",
			header:   []byte("RIFF\x24\x00\x00\x00WEBPVP8 "),
			wantMIME: "image/webp",
			wantOK:   true,
		},
		{
			name:     "valid GIF",
			filename: "anim.gif",
			header:   []byte("GIF89a\x01\x00"),
			wantMIME: "image/gif",
			wantOK:   true,
		},
		{
			name:     "valid AVIF",
			filename: "shot.avif",
			header:   []byte("\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avif"),
			wantMIME: "image/avif",
			wantOK:   true,
		},
		{
			name:     "rejects SVG even with svg content",
			filename: "vector.svg",
			header:   []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"),
			wantOK:   false,
		},
		{
			name:     "rejects HTML disguised as PNG",
			filename: "xss.png",
			header:   []byte("<html><script>alert(1)</script></html>"),
			wantOK:   false,
		},
		{
			name:     "rejects JPEG bytes with .png extension",
			filename: "mismatch.png",
			header:   []byte{0xff, 0xd8, 0xff, 0xe0},
			wantOK:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mime, ok := SafePreviewMIME(tc.filename, tc.header)
			if ok != tc.wantOK || mime != tc.wantMIME {
				t.Fatalf("SafePreviewMIME(%q) = (%q, %v), want (%q, %v)", tc.filename, mime, ok, tc.wantMIME, tc.wantOK)
			}
		})
	}
}
