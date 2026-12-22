package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Emmanue707/sealim/registry/internal/hexutil"
	"github.com/Emmanue707/sealim/registry/internal/store"
)

const (
	defaultListLimit = 50
	maxListLimit     = 100
)

type listResponse struct {
	Items      []documentStatusJSON `json:"items"`
	NextCursor *string              `json:"next_cursor"`
}

func (s *Server) listDocuments(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	var keyID string
	if v := q.Get("key_id"); v != "" {
		_, lower, err := hexutil.DecodeFixedLower(v, 8)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid key_id")
			return
		}
		keyID = lower
	}

	status := q.Get("status")
	if status != "" && status != "valid" && status != "revoked" && status != "superseded" {
		writeError(w, http.StatusBadRequest, "invalid status")
		return
	}

	var since *time.Time
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since")
			return
		}
		u := t.UTC()
		since = &u
	}

	limit := defaultListLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		if n > maxListLimit {
			n = maxListLimit
		}
		limit = n
	}

	fetch := limit + 1
	filter := store.ListFilter{
		KeyID:  keyID,
		Status: status,
		Since:  since,
		Limit:  fetch,
	}

	if cur := q.Get("cursor"); cur != "" {
		afterUpdated, afterDocID, err := decodeListCursor(cur)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid cursor")
			return
		}
		filter.AfterUpdated = &afterUpdated
		filter.AfterDocID = afterDocID
	}

	rows, err := s.Store.ListDocuments(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	var nextCursor *string
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		enc := encodeListCursor(last.UpdatedAt, last.DocID)
		nextCursor = &enc
	}

	items := make([]documentStatusJSON, len(rows))
	for i := range rows {
		items[i] = documentStatus(rows[i])
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(listResponse{Items: items, NextCursor: nextCursor})
}

func encodeListCursor(updated time.Time, docID string) string {
	raw := updated.UTC().Format(time.RFC3339) + "\n" + docID
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeListCursor(cur string) (time.Time, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cur)
	if err != nil {
		return time.Time{}, "", err
	}
	parts := strings.SplitN(string(raw), "\n", 2)
	if len(parts) != 2 {
		return time.Time{}, "", errors.New("invalid cursor")
	}
	t, err := time.Parse(time.RFC3339, parts[0])
	if err != nil {
		return time.Time{}, "", err
	}
	if _, _, err := hexutil.DecodeFixedLower(parts[1], 16); err != nil {
		return time.Time{}, "", err
	}
	return t.UTC(), strings.ToLower(parts[1]), nil
}
