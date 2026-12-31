// Package transfer implements HTTP-agnostic file/folder sharing, os.Root-confined
// atomic receiving, and real-time room storage with SSE event fan-out.
package transfer

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dea1j/landrop/internal/security"
)

const copyBufferSize = 32 * 1024

var (
	// ErrNoFiles indicates no shareable regular files were found across the given paths.
	ErrNoFiles = errors.New("no shareable files found")
	// ErrSymlinkRefused indicates a symlink was rejected under default symlink safety policy.
	ErrSymlinkRefused = errors.New("symlinks are refused by default")
	// ErrFileNotFound indicates a requested transfer item ID does not exist.
	ErrFileNotFound = errors.New("file not found")
)

// SourceOptions configures how outbound files and directories are indexed and zipped.
type SourceOptions struct {
	IncludeHidden bool
	ZipStore      bool
}

// SourceFile describes a single shareable file in a Source manifest.
type SourceFile struct {
	ID          string
	Name        string
	RelPath     string
	Size        int64
	ModTime     time.Time
	Previewable bool

	root     *os.Root
	rootPath string
}

// Source holds an immutable manifest of files to share over LAN.
// Directory entries are backed by os.Root handles to prevent TOCTOU symlink escapes.
type Source struct {
	files           []SourceFile
	byID            map[string]int
	roots           []*os.Root
	totalSize       int64
	archiveName     string
	zipStore        bool
	skippedHidden   int
	skippedSymlinks int
}

// NewSource scans paths and constructs an immutable Source manifest.
// Dotfiles inside directories are skipped unless opts.IncludeHidden is true.
// Symlinks are refused at top level and skipped inside walked directories.
func NewSource(paths []string, opts SourceOptions) (*Source, error) {
	if len(paths) == 0 {
		return nil, ErrNoFiles
	}

	s := &Source{
		byID:     make(map[string]int),
		zipStore: opts.ZipStore,
	}

	usedRelPaths := make(map[string]struct{})
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			if closeErr := s.Close(); closeErr != nil {
				return
			}
		}
	}()

	for _, rawPath := range paths {
		cleanPath := filepath.Clean(rawPath)
		info, err := os.Lstat(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("stat %q: %w", rawPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %q", ErrSymlinkRefused, rawPath)
		}

		if info.IsDir() {
			if walkErr := s.addDirectory(cleanPath, opts.IncludeHidden, usedRelPaths); walkErr != nil {
				return nil, walkErr
			}
			continue
		}

		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("path %q is not a regular file or directory", rawPath)
		}

		if fileErr := s.addExplicitFile(cleanPath, info, usedRelPaths); fileErr != nil {
			return nil, fileErr
		}
	}

	if len(s.files) == 0 {
		return nil, ErrNoFiles
	}

	s.archiveName = computeArchiveName(paths, len(s.files))
	cleanupOnErr = false
	return s, nil
}

func (s *Source) addExplicitFile(cleanPath string, info os.FileInfo, usedRelPaths map[string]struct{}) error {
	parentDir := filepath.Dir(cleanPath)
	fileName := filepath.Base(cleanPath)
	root, err := os.OpenRoot(parentDir)
	if err != nil {
		return fmt.Errorf("open parent root %q: %w", parentDir, err)
	}
	s.roots = append(s.roots, root)

	base := security.SanitizeFilename(fileName)
	rel := uniqueRelPath(base, usedRelPaths)
	id := strconv.Itoa(len(s.files) + 1)

	entry := SourceFile{
		ID:          id,
		Name:        fileName,
		RelPath:     rel,
		Size:        info.Size(),
		ModTime:     info.ModTime().UTC(),
		Previewable: IsPreviewableExt(base),
		root:        root,
		rootPath:    fileName,
	}
	s.byID[id] = len(s.files)
	s.files = append(s.files, entry)
	s.totalSize += info.Size()
	return nil
}

func (s *Source) addDirectory(dirPath string, includeHidden bool, usedRelPaths map[string]struct{}) error {
	root, err := os.OpenRoot(dirPath)
	if err != nil {
		return fmt.Errorf("open directory root %q: %w", dirPath, err)
	}
	s.roots = append(s.roots, root)

	topPrefix := security.SanitizeFilename(filepath.Base(dirPath))
	if topPrefix == "" || topPrefix == security.DefaultFilename {
		if abs, absErr := filepath.Abs(dirPath); absErr == nil {
			topPrefix = security.SanitizeFilename(filepath.Base(abs))
		}
	}

	rootFS := root.FS()
	walkErr := fs.WalkDir(rootFS, ".", func(rel string, d fs.DirEntry, entryErr error) error {
		if entryErr != nil {
			return entryErr
		}
		if rel == "." {
			return nil
		}

		name := d.Name()
		if !includeHidden && strings.HasPrefix(name, ".") {
			s.skippedHidden++
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if d.Type()&os.ModeSymlink != 0 {
			s.skippedSymlinks++
			return nil
		}

		if d.IsDir() {
			return nil
		}

		info, lstatErr := root.Lstat(rel)
		if lstatErr != nil {
			return fmt.Errorf("lstat %q: %w", rel, lstatErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			s.skippedSymlinks++
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		archiveRel := path.Join(topPrefix, rel)
		archiveRel = uniqueRelPath(archiveRel, usedRelPaths)
		id := strconv.Itoa(len(s.files) + 1)

		entry := SourceFile{
			ID:          id,
			Name:        name,
			RelPath:     archiveRel,
			Size:        info.Size(),
			ModTime:     info.ModTime().UTC(),
			Previewable: IsPreviewableExt(name),
			root:        root,
			rootPath:    rel,
		}
		s.byID[id] = len(s.files)
		s.files = append(s.files, entry)
		s.totalSize += info.Size()
		return nil
	})
	if walkErr != nil {
		return fmt.Errorf("walk directory %q: %w", dirPath, walkErr)
	}
	return nil
}

// Files returns a copy of all shareable file metadata in manifest order.
func (s *Source) Files() []SourceFile {
	out := make([]SourceFile, len(s.files))
	copy(out, s.files)
	return out
}

// FileByID looks up metadata for a file ID.
func (s *Source) FileByID(id string) (SourceFile, bool) {
	idx, ok := s.byID[id]
	if !ok {
		return SourceFile{}, false
	}
	return s.files[idx], true
}

// IsSingleFile reports whether this source shares exactly one file.
func (s *Source) IsSingleFile() bool {
	return len(s.files) == 1
}

// TotalSize returns the sum of all shared file sizes in bytes.
func (s *Source) TotalSize() int64 {
	return s.totalSize
}

// ArchiveName returns the default ZIP filename for "Download All (ZIP)".
func (s *Source) ArchiveName() string {
	return s.archiveName
}

// SkippedHidden returns the number of hidden entries skipped during directory walks.
func (s *Source) SkippedHidden() int {
	return s.skippedHidden
}

// SkippedSymlinks returns the number of symlinks skipped during directory walks.
func (s *Source) SkippedSymlinks() int {
	return s.skippedSymlinks
}

// OpenFile opens the underlying file for id strictly through os.Root, re-checking symlink safety.
func (s *Source) OpenFile(id string) (*os.File, SourceFile, error) {
	idx, ok := s.byID[id]
	if !ok {
		return nil, SourceFile{}, ErrFileNotFound
	}
	entry := s.files[idx]

	info, err := entry.root.Lstat(entry.rootPath)
	if err != nil {
		return nil, SourceFile{}, fmt.Errorf("lstat %q: %w", entry.RelPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, SourceFile{}, fmt.Errorf("%w: %q", ErrSymlinkRefused, entry.RelPath)
	}
	f, err := entry.root.Open(entry.rootPath)
	if err != nil {
		return nil, SourceFile{}, fmt.Errorf("open %q: %w", entry.RelPath, err)
	}
	return f, entry, nil
}

// WriteZip streams all files in the Source directly as a ZIP archive into w without
// creating any temporary ZIP file on disk. It returns total archive bytes written.
func (s *Source) WriteZip(ctx context.Context, w io.Writer) (int64, error) {
	cw := &countingWriter{w: w}
	zw := zip.NewWriter(cw)

	buf := make([]byte, copyBufferSize)
	for _, entry := range s.files {
		if err := ctx.Err(); err != nil {
			return cw.n, errors.Join(err, zw.Close())
		}
		if err := s.writeZipEntry(ctx, zw, entry.ID, buf); err != nil {
			return cw.n, errors.Join(err, zw.Close())
		}
	}

	if err := zw.Close(); err != nil {
		return cw.n, fmt.Errorf("finalize zip stream: %w", err)
	}
	return cw.n, nil
}

func (s *Source) writeZipEntry(ctx context.Context, zw *zip.Writer, id string, buf []byte) error {
	f, entry, err := s.OpenFile(id)
	if err != nil {
		return err
	}

	hdr := &zip.FileHeader{
		Name:     entry.RelPath,
		Method:   zipMethodForFile(entry.Name, s.zipStore),
		Modified: entry.ModTime,
	}

	ew, err := zw.CreateHeader(hdr)
	if err != nil {
		return errors.Join(fmt.Errorf("create zip header %q: %w", entry.RelPath, err), f.Close())
	}

	if err := copyContext(ctx, ew, f, buf); err != nil {
		return errors.Join(fmt.Errorf("stream zip entry %q: %w", entry.RelPath, err), f.Close())
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close %q: %w", entry.RelPath, err)
	}
	return nil
}

// Close releases all directory os.Root handles held by Source.
func (s *Source) Close() error {
	var errs []error
	for _, r := range s.roots {
		if r != nil {
			if err := r.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	s.roots = nil
	return errors.Join(errs...)
}

// IsPreviewableExt reports whether filename has an extension in the safe raster image allowlist.
// SVG and HTML are intentionally excluded to prevent stored XSS.
func IsPreviewableExt(name string) bool {
	_, ok := safePreviewExts[strings.ToLower(filepath.Ext(name))]
	return ok
}

// SafePreviewMIME validates that BOTH the filename extension and the leading magic bytes
// match an allowlisted safe raster image format.
func SafePreviewMIME(name string, header []byte) (string, bool) {
	extMIME, ok := safePreviewExts[strings.ToLower(filepath.Ext(name))]
	if !ok {
		return "", false
	}
	detected, ok := detectRasterMagic(header)
	if !ok || detected != extMIME {
		return "", false
	}
	return detected, true
}

var safePreviewExts = map[string]string{
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".webp": "image/webp",
	".gif":  "image/gif",
	".avif": "image/avif",
}

func detectRasterMagic(b []byte) (string, bool) {
	switch {
	case len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "image/png", true
	case len(b) >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff:
		return "image/jpeg", true
	case len(b) >= 6 && (string(b[:6]) == "GIF87a" || string(b[:6]) == "GIF89a"):
		return "image/gif", true
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "image/webp", true
	case len(b) >= 12 && string(b[4:8]) == "ftyp" && isAVIFBrand(b):
		return "image/avif", true
	default:
		return "", false
	}
}

func isAVIFBrand(b []byte) bool {
	major := string(b[8:12])
	if major == "avif" || major == "avis" {
		return true
	}
	if major != "mif1" && major != "msf1" {
		return false
	}
	// ISO BMFF ftyp box compatible brands start at byte 16 in 4-byte chunks.
	limit := min(len(b), 64)
	for off := 16; off+4 <= limit; off += 4 {
		brand := string(b[off : off+4])
		if brand == "avif" || brand == "avis" {
			return true
		}
	}
	return false
}

var precompressedExts = map[string]struct{}{
	".mp4": {}, ".m4v": {}, ".mov": {}, ".mkv": {}, ".webm": {}, ".avi": {},
	".mp3": {}, ".m4a": {}, ".aac": {}, ".ogg": {}, ".opus": {}, ".flac": {},
	".jpg": {}, ".jpeg": {}, ".png": {}, ".gif": {}, ".webp": {}, ".avif": {}, ".heic": {}, ".heif": {},
	".zip": {}, ".gz": {}, ".tgz": {}, ".bz2": {}, ".xz": {}, ".zst": {}, ".7z": {}, ".rar": {},
	".pdf": {}, ".woff2": {}, ".dmg": {}, ".apk": {}, ".ipa": {},
}

func zipMethodForFile(name string, forceStore bool) uint16 {
	if forceStore {
		return zip.Store
	}
	if _, precompressed := precompressedExts[strings.ToLower(filepath.Ext(name))]; precompressed {
		return zip.Store
	}
	return zip.Deflate
}

func uniqueRelPath(candidate string, used map[string]struct{}) string {
	if _, exists := used[candidate]; !exists {
		used[candidate] = struct{}{}
		return candidate
	}
	dir, file := path.Split(candidate)
	for i := 1; ; i++ {
		alt := dir + security.CollisionName(file, i)
		if _, exists := used[alt]; !exists {
			used[alt] = struct{}{}
			return alt
		}
	}
}

func computeArchiveName(paths []string, fileCount int) string {
	if len(paths) == 1 {
		base := security.SanitizeFilename(filepath.Base(filepath.Clean(paths[0])))
		if base != "" && base != security.DefaultFilename {
			stem, _ := security.SplitStemAndExt(base)
			if stem != "" {
				return stem + ".zip"
			}
			return base + ".zip"
		}
	}
	if fileCount == 1 {
		return "landrop-file.zip"
	}
	return "landrop-files.zip"
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func copyContext(ctx context.Context, dst io.Writer, src io.Reader, buf []byte) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}
