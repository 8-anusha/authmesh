package audit

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
)

type Lister interface {
	List(ctx context.Context, f Filter) ([]Record, error)
}

// ListHandler serves GET /api/v1/audit?limit=&type=&actor=&outcome=
// Route-level authorization (admins only) is enforced by the OPA middleware.
func ListHandler(l Lister) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		recs, err := l.List(r.Context(), Filter{
			Limit: limit, Type: q.Get("type"), Actor: q.Get("actor"), Outcome: q.Get("outcome"),
		})
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			slog.Error("audit list failed", "err", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "audit store unavailable"})
			return
		}
		if recs == nil {
			recs = []Record{}
		}
		_ = json.NewEncoder(w).Encode(recs)
	}
}
