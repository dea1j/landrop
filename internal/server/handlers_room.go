package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/dea1j/landrop/internal/transfer"
)

func (s *Server) handleRoomList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"items": s.room.List(),
	})
}

func (s *Server) handleRoomAddText(w http.ResponseWriter, r *http.Request) {
	text, status, errMsg := readBoundedTextBody(r, s.maxTextSize)
	if errMsg != "" {
		writeErrorJSON(w, status, errMsg)
		return
	}

	item, err := s.room.AddText(text)
	if err != nil {
		switch {
		case errors.Is(err, transfer.ErrEmptyText):
			writeErrorJSON(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, transfer.ErrTextTooLarge):
			writeErrorJSON(w, http.StatusRequestEntityTooLarge, err.Error())
		case errors.Is(err, transfer.ErrRoomFull):
			writeErrorJSON(w, http.StatusConflict, err.Error())
		default:
			s.notifyError("room add text", err)
			writeErrorJSON(w, http.StatusInternalServerError, "failed to add text item")
		}
		return
	}

	if s.hooks.OnRoomEvent != nil {
		itemCopy := item
		s.hooks.OnRoomEvent(transfer.RoomEvent{Type: "item_added", Item: &itemCopy}, clientIP(r))
	}
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleRoomAddFile(w http.ResponseWriter, r *http.Request) {
	s.beginTransfer()
	defer s.endTransfer()

	rawFilename := decodeHeaderFilename(r)
	item, err := s.room.AddFile(r.Context(), rawFilename, r.Body)
	if err != nil {
		switch {
		case errors.Is(err, transfer.ErrFileTooLarge), errors.Is(err, transfer.ErrTotalQuotaExceeded):
			writeErrorJSON(w, http.StatusRequestEntityTooLarge, err.Error())
		case errors.Is(err, transfer.ErrRoomFull):
			writeErrorJSON(w, http.StatusConflict, err.Error())
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return
		default:
			s.notifyError("room add file", err)
			writeErrorJSON(w, http.StatusInternalServerError, "failed to upload room file")
		}
		return
	}

	if s.hooks.OnRoomEvent != nil {
		itemCopy := item
		s.hooks.OnRoomEvent(transfer.RoomEvent{Type: "item_added", Item: &itemCopy}, clientIP(r))
	}
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleRoomDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.room.Delete(id); err != nil {
		if errors.Is(err, transfer.ErrItemNotFound) {
			writeErrorJSON(w, http.StatusNotFound, "item not found")
			return
		}
		s.notifyError("room delete item", err)
		writeErrorJSON(w, http.StatusInternalServerError, "failed to delete item")
		return
	}

	if s.hooks.OnRoomEvent != nil {
		s.hooks.OnRoomEvent(transfer.RoomEvent{Type: "item_deleted", ItemID: id}, clientIP(r))
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (s *Server) handleRoomFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, item, err := s.room.OpenFile(id)
	if err != nil {
		if errors.Is(err, transfer.ErrItemNotFound) || errors.Is(err, transfer.ErrFileNotFound) {
			writeErrorJSON(w, http.StatusNotFound, "file not found")
			return
		}
		s.notifyError("room open file", err)
		writeErrorJSON(w, http.StatusInternalServerError, "failed to open file")
		return
	}
	defer closeFileBestEffort(f)

	s.beginTransfer()
	defer s.endTransfer()

	setAttachmentDisposition(w, item.Filename)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, item.Filename, item.CreatedAt, f)
}

func (s *Server) handleRoomPreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, item, err := s.room.OpenFile(id)
	if err != nil {
		if errors.Is(err, transfer.ErrItemNotFound) || errors.Is(err, transfer.ErrFileNotFound) {
			writeErrorJSON(w, http.StatusNotFound, "file not found")
			return
		}
		s.notifyError("room open preview", err)
		writeErrorJSON(w, http.StatusInternalServerError, "failed to open preview")
		return
	}
	defer closeFileBestEffort(f)

	serveSafePreview(w, r, f, item.Filename, item.CreatedAt)
}

func (s *Server) handleRoomEvents(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch, unsub := s.room.Subscribe()
	defer unsub()

	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		return
	}

	ticker := time.NewTicker(s.sseHeartbeat)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.streamDone:
			return
		case <-ticker.C:
			if _, pingErr := fmt.Fprint(w, ": ping\n\n"); pingErr != nil {
				return
			}
			if flushErr := rc.Flush(); flushErr != nil {
				return
			}
		case ev, ok := <-ch:
			if !ok {
				return
			}
			payload, marshalErr := json.Marshal(ev)
			if marshalErr != nil {
				continue
			}
			if _, writeErr := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload); writeErr != nil {
				return
			}
			if flushErr := rc.Flush(); flushErr != nil {
				return
			}
		}
	}
}
