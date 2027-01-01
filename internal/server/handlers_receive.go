package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/dea1j/landrop/internal/transfer"
)

func (s *Server) handleReceiveUpload(w http.ResponseWriter, r *http.Request) {
	s.beginTransfer()
	defer s.endTransfer()

	rawFilename := decodeHeaderFilename(r)
	saved, err := s.sink.Save(r.Context(), rawFilename, r.Body)
	if err != nil {
		switch {
		case errors.Is(err, transfer.ErrFileTooLarge), errors.Is(err, transfer.ErrTotalQuotaExceeded):
			writeErrorJSON(w, http.StatusRequestEntityTooLarge, err.Error())
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return
		default:
			s.notifyError("save upload", err)
			writeErrorJSON(w, http.StatusInternalServerError, "failed to save upload")
		}
		return
	}

	if s.hooks.OnUpload != nil {
		s.hooks.OnUpload(saved, clientIP(r))
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"name":          saved.Name,
		"original_name": saved.OriginalName,
		"size":          saved.Size,
		"sha256":        saved.SHA256,
		"overwritten":   saved.Overwritten,
		"previewable":   saved.Previewable,
	})

	if isBatchFinal(r) {
		s.triggerOnce()
	}
}

func (s *Server) handleReceiveText(w http.ResponseWriter, r *http.Request) {
	text, status, errMsg := readBoundedTextBody(r, s.maxTextSize)
	if errMsg != "" {
		writeErrorJSON(w, status, errMsg)
		return
	}

	var savedPtr *transfer.SavedFile
	if s.saveText {
		saved, err := s.sink.SaveText(r.Context(), text, time.Now())
		if err != nil {
			switch {
			case errors.Is(err, transfer.ErrFileTooLarge), errors.Is(err, transfer.ErrTotalQuotaExceeded):
				writeErrorJSON(w, http.StatusRequestEntityTooLarge, err.Error())
			default:
				s.notifyError("save text snippet", err)
				writeErrorJSON(w, http.StatusInternalServerError, "failed to save text snippet")
			}
			return
		}
		savedPtr = &saved
	}

	if s.hooks.OnText != nil {
		s.hooks.OnText(text, savedPtr, clientIP(r))
	}

	resp := map[string]any{
		"received": true,
		"size":     len(text),
	}
	if savedPtr != nil {
		resp["saved_as"] = savedPtr.Name
		resp["sha256"] = savedPtr.SHA256
	}
	writeJSON(w, http.StatusCreated, resp)
	s.triggerOnce()
}

// readBoundedTextBody accepts either JSON {"text": "..."} or raw text/plain up to maxBytes.
func readBoundedTextBody(r *http.Request, maxBytes int64) (text string, status int, errMsg string) {
	// Allow slight JSON envelope overhead when parsing {"text": "..."}.
	readLimit := maxBytes + 1024
	raw, err := io.ReadAll(io.LimitReader(r.Body, readLimit+1))
	if err != nil {
		return "", http.StatusBadRequest, "failed to read text body"
	}

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		if int64(len(raw)) > readLimit {
			return "", http.StatusRequestEntityTooLarge, "text snippet exceeds maximum size"
		}
		var payload struct {
			Text string `json:"text"`
		}
		if decErr := json.Unmarshal(raw, &payload); decErr != nil {
			return "", http.StatusBadRequest, "invalid JSON text payload"
		}
		text = payload.Text
	} else {
		text = string(raw)
	}

	if int64(len(text)) > maxBytes {
		return "", http.StatusRequestEntityTooLarge, "text snippet exceeds maximum size"
	}
	if strings.TrimSpace(text) == "" {
		return "", http.StatusBadRequest, "text snippet must not be empty"
	}
	return text, 0, ""
}
