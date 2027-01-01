package server

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dea1j/landrop/internal/transfer"
)

type fileInfoDTO struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	RelPath     string    `json:"rel_path"`
	Size        int64     `json:"size"`
	ModTime     time.Time `json:"mod_time"`
	Previewable bool      `json:"previewable"`
}

func (s *Server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	switch s.mode {
	case ModeSend:
		srcFiles := s.source.Files()
		files := make([]fileInfoDTO, 0, len(srcFiles))
		for _, f := range srcFiles {
			files = append(files, fileInfoDTO{
				ID:          f.ID,
				Name:        f.Name,
				RelPath:     f.RelPath,
				Size:        f.Size,
				ModTime:     f.ModTime,
				Previewable: f.Previewable,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":         s.mode,
			"once":         s.once,
			"single_file":  s.source.IsSingleFile(),
			"archive_name": s.source.ArchiveName(),
			"total_size":   s.source.TotalSize(),
			"files":        files,
		})
	case ModeReceive:
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":          s.mode,
			"once":          s.once,
			"save_text":     s.saveText,
			"max_text_size": s.maxTextSize,
		})
	case ModeRoom:
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":  s.mode,
			"items": s.room.List(),
		})
	}
}

func (s *Server) handleSendFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, entry, err := s.source.OpenFile(id)
	if err != nil {
		if errors.Is(err, transfer.ErrFileNotFound) {
			writeErrorJSON(w, http.StatusNotFound, "file not found")
			return
		}
		s.notifyError("open send file", err)
		writeErrorJSON(w, http.StatusInternalServerError, "failed to open file")
		return
	}
	defer closeFileBestEffort(f)

	s.beginTransfer()
	defer s.endTransfer()

	setAttachmentDisposition(w, entry.Name)
	w.Header().Set("Cache-Control", "no-store")

	tracker := &downloadTracker{ResponseWriter: w}
	http.ServeContent(tracker, r, entry.Name, entry.ModTime, f)

	if isCompletedDownload(r.Method, tracker, entry.Size) {
		if s.hooks.OnDownload != nil {
			s.hooks.OnDownload(entry.Name, entry.Size, clientIP(r))
		}
		s.triggerOnce()
	}
}

func (s *Server) handleSendPreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, entry, err := s.source.OpenFile(id)
	if err != nil {
		if errors.Is(err, transfer.ErrFileNotFound) {
			writeErrorJSON(w, http.StatusNotFound, "file not found")
			return
		}
		s.notifyError("open send preview", err)
		writeErrorJSON(w, http.StatusInternalServerError, "failed to open file")
		return
	}
	defer closeFileBestEffort(f)

	serveSafePreview(w, r, f, entry.Name, entry.ModTime)
}

func (s *Server) handleSendDownloadAll(w http.ResponseWriter, r *http.Request) {
	s.beginTransfer()
	defer s.endTransfer()

	archiveName := s.source.ArchiveName()
	w.Header().Set("Content-Type", "application/zip")
	setAttachmentDisposition(w, archiveName)
	w.Header().Set("Cache-Control", "no-store")

	written, err := s.source.WriteZip(r.Context(), w)
	if err != nil {
		if r.Context().Err() == nil {
			s.notifyError("stream zip archive", err)
		}
		return
	}

	if s.hooks.OnArchiveDownload != nil {
		s.hooks.OnArchiveDownload(archiveName, written, clientIP(r))
	}
	s.triggerOnce()
}

// serveSafePreview validates magic bytes + extension against the safe raster allowlist
// and enforces Content-Security-Policy: sandbox so SVG/HTML can never execute inline.
func serveSafePreview(w http.ResponseWriter, r *http.Request, f *os.File, filename string, modTime time.Time) {
	var head [64]byte
	n, err := f.Read(head[:])
	if err != nil && !errors.Is(err, io.EOF) {
		writeErrorJSON(w, http.StatusInternalServerError, "failed to inspect file")
		return
	}

	mimeType, ok := transfer.SafePreviewMIME(filename, head[:n])
	if !ok {
		writeErrorJSON(w, http.StatusUnsupportedMediaType, "inline preview not supported for this file type")
		return
	}

	if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
		writeErrorJSON(w, http.StatusInternalServerError, "failed to seek file")
		return
	}

	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("Cache-Control", "private, max-age=300")
	http.ServeContent(w, r, filename, modTime, f)
}

type downloadTracker struct {
	http.ResponseWriter
	status       int
	bytesWritten int64
}

func (d *downloadTracker) WriteHeader(code int) {
	if d.status == 0 {
		d.status = code
	}
	d.ResponseWriter.WriteHeader(code)
}

func (d *downloadTracker) Write(p []byte) (int, error) {
	if d.status == 0 {
		d.status = http.StatusOK
	}
	n, err := d.ResponseWriter.Write(p)
	d.bytesWritten += int64(n)
	return n, err
}

func (d *downloadTracker) Unwrap() http.ResponseWriter {
	return d.ResponseWriter
}

// isCompletedDownload implements smart --once completion for send mode:
//   - Ignores HEAD requests and non-200/206 responses.
//   - Counts full 200 OK responses that delivered all fileSize bytes.
//   - Counts 206 Partial Content responses that delivered through the final byte (end == fileSize-1),
//     ignoring tiny mobile Safari/Chrome Range probes like bytes=0-1.
func isCompletedDownload(method string, tr *downloadTracker, fileSize int64) bool {
	if method != http.MethodGet {
		return false
	}
	status := tr.status
	if status == 0 {
		status = http.StatusOK
	}

	if status == http.StatusOK {
		return tr.bytesWritten == fileSize
	}
	if status != http.StatusPartialContent || fileSize <= 0 {
		return false
	}

	start, end, total, ok := parseContentRange(tr.Header().Get("Content-Range"))
	if !ok || total != fileSize || end != fileSize-1 {
		return false
	}
	expectedLen := end - start + 1
	return tr.bytesWritten >= expectedLen
}

// parseContentRange parses "bytes <start>-<end>/<total>".
func parseContentRange(raw string) (start, end, total int64, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(raw), "bytes ")
	if !found {
		return 0, 0, 0, false
	}
	rangePart, totalPart, found := strings.Cut(rest, "/")
	if !found || totalPart == "*" {
		return 0, 0, 0, false
	}
	startStr, endStr, found := strings.Cut(rangePart, "-")
	if !found {
		return 0, 0, 0, false
	}
	s, err1 := strconv.ParseInt(startStr, 10, 64)
	e, err2 := strconv.ParseInt(endStr, 10, 64)
	t, err3 := strconv.ParseInt(totalPart, 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || s < 0 || e < s || t <= 0 {
		return 0, 0, 0, false
	}
	return s, e, t, true
}

func closeFileBestEffort(f *os.File) {
	if err := f.Close(); err != nil {
		return
	}
}
