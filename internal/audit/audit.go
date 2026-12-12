// Package audit records security-relevant events (authorization decisions and
// user lifecycle changes) to an append-only Postgres table.
package audit

import (
	"context"
	"log/slog"
	"time"

	"github.com/your-username/authmesh/internal/metrics"
)

// Event is one auditable action.
//
// Outcome is "allow" | "deny" | "error" for authorization decisions and
// "success" | "failure" for user lifecycle changes.
type Event struct {
	Type          string         `json:"type"` // authz.decision | user.create | user.activate | user.deactivate
	ActorSub      string         `json:"actor_sub"`
	ActorUsername string         `json:"actor"`
	Action        string         `json:"action"`
	ResourceType  string         `json:"resource_type"`
	Resource      string         `json:"resource"`
	Outcome       string         `json:"outcome"`
	Detail        map[string]any `json:"detail,omitempty"`
}

// Record is an Event as stored.
type Record struct {
	ID int64     `json:"id"`
	At time.Time `json:"at"`
	Event
}

type Recorder interface {
	Record(ctx context.Context, e Event) error
}

// Log writes an event and never blocks or fails the caller: a failed audit
// write is logged loudly (with the full event, so the application log is a
// fallback record) instead of failing the user's request. A nil recorder is a no-op.
//
// The write uses a context detached from the request, so a client that
// disconnects mid-request doesn't cancel its own audit record.
func Log(ctx context.Context, r Recorder, e Event) {
	if r == nil {
		return
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := r.Record(wctx, e); err != nil {
		metrics.AuditWriteFailures.Inc()
		slog.Error("AUDIT WRITE FAILED",
			"err", err, "event_type", e.Type, "actor", e.ActorUsername,
			"action", e.Action, "resource_type", e.ResourceType, "resource", e.Resource, "outcome", e.Outcome)
	}
}
