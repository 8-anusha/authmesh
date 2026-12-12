package audit

import (
	"context"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/your-username/authmesh/internal/metrics"
)

type failingRecorder struct{}

func (failingRecorder) Record(context.Context, Event) error { return errors.New("db down") }

func TestFailedAuditWriteIsCounted(t *testing.T) {
	before := testutil.ToFloat64(metrics.AuditWriteFailures)
	Log(context.Background(), failingRecorder{}, Event{Type: "authz.decision", Outcome: "allow"})
	if got := testutil.ToFloat64(metrics.AuditWriteFailures); got != before+1 {
		t.Fatalf("audit failure counter = %v, want %v", got, before+1)
	}
}

func TestNilRecorderIsNotAFailure(t *testing.T) {
	before := testutil.ToFloat64(metrics.AuditWriteFailures)
	Log(context.Background(), nil, Event{})
	if got := testutil.ToFloat64(metrics.AuditWriteFailures); got != before {
		t.Fatal("a nil recorder must not count as a failed write")
	}
}
