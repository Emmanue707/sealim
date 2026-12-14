package api

import (
	"encoding/json"
	"net/http"
)

type statsBody struct {
	Valid      int64 `json:"valid"`
	Revoked    int64 `json:"revoked"`
	Superseded int64 `json:"superseded"`
	Total      int64 `json:"total"`
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	c, err := s.Store.StatusCounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(statsBody{
		Valid:      c.Valid,
		Revoked:    c.Revoked,
		Superseded: c.Superseded,
		Total:      c.Total,
	})
}
