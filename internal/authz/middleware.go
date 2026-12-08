package authz

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/your-username/authmesh/internal/auth"
)

// Require returns middleware that authorizes `action` on the resource derived
// from the request. It must run after auth.RequireAuth.
//
//	401 -> no authenticated user
//	403 -> OPA said no
//	503 -> OPA unavailable (fail closed)
func (c *Client) Require(action string, resource func(*http.Request) Resource) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := auth.UserFrom(r.Context())
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated"})
				return
			}
			in := Input{User: user, Action: action, Resource: resource(r)}

			allowed, err := c.Allowed(r.Context(), in)
			if err != nil {
				slog.Error("authorization unavailable, denying", "err", err, "user", user.Username)
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authorization unavailable"})
				return
			}
			slog.Info("authz decision", "user", user.Username, "action", action,
				"environment", in.Resource.Environment, "allowed", allowed)
			if !allowed {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
