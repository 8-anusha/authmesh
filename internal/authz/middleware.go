package authz

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/your-username/authmesh/internal/audit"
	"github.com/your-username/authmesh/internal/auth"
	"github.com/your-username/authmesh/internal/metrics"
)

// Require returns middleware that authorizes `action` on the resource derived
// from the request. It must run after auth.RequireAuth. Every decision is audited.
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
			res := resource(r)
			in := Input{User: user, Action: action, Resource: res}

			start := time.Now()
			allowed, err := c.Allowed(r.Context(), in)
			metrics.OPADuration.Observe(time.Since(start).Seconds())
			if err != nil {
				metrics.OPAErrors.Inc()
				slog.Error("authorization unavailable, denying", "err", err, "user", user.Username)
				c.record(r.Context(), user, action, res, "error", map[string]any{"error": err.Error()})
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authorization unavailable"})
				return
			}

			outcome := "deny"
			if allowed {
				outcome = "allow"
			}
			c.record(r.Context(), user, action, res, outcome, nil)
			slog.Info("authz decision", "user", user.Username, "action", action,
				"environment", res.Environment, "type", res.Type, "allowed", allowed)

			if !allowed {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (c *Client) record(ctx context.Context, u auth.User, action string, res Resource, outcome string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	// Roles/groups at decision time are the key forensic fact: they may change later.
	detail["roles"] = u.Roles
	detail["groups"] = u.Groups
	rtype, name := describe(res)
	// rtype is a fixed set ("environment", "users", "audit"), safe as a label; the raw name is not.
	metrics.AuthzDecisions.WithLabelValues(action, rtype, outcome).Inc()
	audit.Log(ctx, c.Audit, audit.Event{
		Type: "authz.decision", ActorSub: u.Subject, ActorUsername: u.Username,
		Action: action, ResourceType: rtype, Resource: name, Outcome: outcome, Detail: detail,
	})
}

func describe(res Resource) (rtype, name string) {
	if res.Type != "" {
		return res.Type, res.Type
	}
	return "environment", res.Environment
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
